// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Callback arguments of a higher-order method (issue #197, JavaScript form).
//!
//! `xs.map((x) => SQL + x)` lowered to `CallVirtual { method: "map", args: [] }`:
//! the inline function value produced no operand, so the argument slot vanished,
//! the call graph had no callback to resolve, and the callback's result never
//! reached the call's destination. The argument now keeps its slot as the
//! extracted IR's name, the same reference a named callback already used.

use super::*;
use crate::analysis::taint::config::TaintConfig;
use crate::analysis::taint::engine::{BackwardTaintEngine, BackwardVerdict};
use crate::harness::lower_source;
use crate::ir::function::{FunctionIR, Instruction, Operand};
use crate::ir::lowering::positional_fn_name;

const ARROW_MAP: &str = r#"
import { exec } from "child_process";

function handler(req) {
  const qs = [1, 2].map((n) => "SELECT " + req.body.payload);
  exec(qs[0]);
}
"#;

const NAMED_MAP: &str = r#"
import { exec } from "child_process";

function mk(n) { return "SELECT " + req.body.payload; }

function handler(req) {
  const qs = [1, 2].map(mk);
  exec(qs[0]);
}
"#;

const CLEAN_CALLBACK: &str = r#"
import { exec } from "child_process";

function handler(req) {
  const qs = [1, 2].map((n) => "SELECT 1");
  exec(qs[0]);
}
"#;

fn config() -> TaintConfig {
    let mut config = TaintConfig::default();
    config.sinks.insert("exec".into());
    config.sources.insert("req.body".into());
    config.sources.insert("req".into());
    config
}

fn graph(src: &str) -> Vec<FunctionIR> {
    let mut fns: Vec<FunctionIR> = lower_source("t.js", src, "js")
        .expect("lower")
        .into_values()
        .collect();
    fns.sort_by(|a, b| a.name.cmp(&b.name));
    fns
}

fn vulnerable(src: &str) -> bool {
    let owned = graph(src);
    let statics: FxHashMap<String, &FunctionIR> =
        owned.iter().map(|ir| (ir.name.clone(), ir)).collect();
    let config = config();
    let prog = ProgramSvfg::new(&statics, &config);
    let mut engine = BackwardTaintEngine::new(&prog, &config);
    engine.run();
    engine
        .findings
        .iter()
        .any(|f| f.verdict == BackwardVerdict::Vulnerable)
}

/// The callback keeps its argument slot, named by the IR the extractor made.
#[test]
fn inline_callback_keeps_its_argument_slot() {
    let owned = graph(ARROW_MAP);
    let handler = owned
        .iter()
        .find(|ir| ir.name == "handler")
        .expect("handler lowered");

    let mut args = None;
    for block in handler.blocks.values() {
        for instr in &block.instructions {
            if let Instruction::CallVirtual {
                method, args: a, ..
            } = instr
                && method == "map"
            {
                args = Some(a.clone());
            }
        }
    }
    let args = args.expect("map call lowered as CallVirtual");

    assert_eq!(args.len(), 1, "the callback must occupy its slot");
    let callback_start = ARROW_MAP.find("(n) =>").expect("arrow in fixture");
    assert_eq!(
        args[0],
        Operand::StringLiteral(positional_fn_name(callback_start)),
        "the slot holds the extracted IR's name"
    );
    assert!(
        owned
            .iter()
            .any(|ir| ir.name == positional_fn_name(callback_start)),
        "the named IR exists"
    );
}

#[test]
fn arrow_callback_result_reaches_the_call_destination() {
    assert!(
        vulnerable(ARROW_MAP),
        "taint inside an inline `.map` callback must reach the sink"
    );
}

/// A named callback already resolved; keep it working through the same path.
#[test]
fn named_callback_result_reaches_the_call_destination() {
    assert!(vulnerable(NAMED_MAP));
}

/// The receiver passes into the callback, not into the result: a callback that
/// returns a constant leaves the map result clean.
#[test]
fn clean_callback_result_stays_clean() {
    assert!(!vulnerable(CLEAN_CALLBACK));
}
