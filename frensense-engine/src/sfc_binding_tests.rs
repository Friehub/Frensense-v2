// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Regression: a component's template is lowered after its script, so a module
//! binding the script assigns inside a function (`function load() { html =
//! req.query.q }`) must be visible to a template write reading that binding.
//! Only the declaration's initializer used to link, which made the write read
//! `''` and hid the flow.

use crate::analysis::forward::ProgramSvfg;
use crate::analysis::taint::config::TaintConfig;
use crate::analysis::taint::engine::{BackwardTaintEngine, BackwardVerdict};
use crate::harness::lower_source;
use crate::ir::function::FunctionIR;
use rustc_hash::FxHashMap;

/// Findings that carry `req.query.q` into a template write.
fn tainted_writes(fns: FxHashMap<String, FunctionIR>) -> usize {
    let owned: Vec<FunctionIR> = fns.into_values().collect();
    let mut statics: FxHashMap<String, &FunctionIR> = FxHashMap::default();
    for ir in &owned {
        statics.insert(ir.name.clone(), ir);
    }
    let mut config = TaintConfig::default();
    config.sources.insert("req.query.q".into());
    config.sinks.insert("vhtml".into());
    let prog = ProgramSvfg::new(&statics, &config);
    let mut engine = BackwardTaintEngine::new(&prog, &config);
    engine.run();
    engine
        .findings
        .iter()
        .filter(|f| f.verdict == BackwardVerdict::Vulnerable)
        .count()
}

#[test]
fn a_module_binding_assigned_in_a_script_function_reaches_the_write() {
    let src = concat!(
        "<script lang=\"ts\">\n",
        "  let html = ''\n",
        "  function load() {\n",
        "    html = req.query.q\n",
        "  }\n",
        "</script>\n",
        "{@html html}\n",
    );
    let fns = lower_source("probe.svelte", src, "svelte").expect("component must lower");
    assert!(
        tainted_writes(fns) > 0,
        "the assignment in `load` must reach the template write"
    );
}

/// A reactive label is the same shape: the value is assigned after the
/// declaration, in a statement the template never reads directly.
#[test]
fn a_reactive_label_assignment_reaches_the_write() {
    let src = concat!(
        "<script lang=\"ts\">\n",
        "  let html = ''\n",
        "  $: html = req.query.q\n",
        "</script>\n",
        "{@html html}\n",
    );
    let fns = lower_source("probe.svelte", src, "svelte").expect("component must lower");
    assert!(tainted_writes(fns) > 0);
}

/// The binding channel must not turn a component that never reassigns into a
/// finding: the declaration's value is still the only one.
#[test]
fn a_component_without_reassignment_stays_clean() {
    let src = concat!(
        "<script lang=\"ts\">\n",
        "  let html = 'static'\n",
        "  const safe = sanitize(html)\n",
        "</script>\n",
        "{@html safe}\n",
    );
    let fns = lower_source("probe.svelte", src, "svelte").expect("component must lower");
    assert_eq!(tainted_writes(fns), 0);
}
