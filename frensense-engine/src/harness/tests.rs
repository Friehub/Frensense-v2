// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Body of `mod tests` in `harness.rs`, kept beside it so the module stays readable.

use super::{lower_source, lower_source_with_facts};
use crate::analysis::taint::facts::seeded_tables;

/// Go parameters used to bind nothing at all: the C `declarator` field
/// the old arm read does not exist on a Go `parameter_declaration`, so
/// every body reference was an undeclared name and the parameter's type -
/// the thing `classify_param_taint` keys on for `*http.Request` and
/// `*gin.Context` - was never recorded. Grouped (`a, b string`) and
/// variadic names share one declaration, so each name has to bind.
#[test]
fn go_parameters_are_bound_with_their_declared_types() {
    let src = r#"
package main

import "net/http"

func handle(request *http.Request, a, b string, rest ...int) {}
"#;
    let fns = lower_source("a.go", src, "go").unwrap();
    let ir = &fns["handle"];
    let bound: Vec<(&str, Option<&str>)> = ir
        .parameters
        .iter()
        .map(|&v| {
            let meta = &ir.var_metadata[&v];
            (
                meta.source_name.as_deref().unwrap_or(""),
                meta.type_name.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        bound,
        vec![
            ("request", Some("*http.Request")),
            ("a", Some("string")),
            ("b", Some("string")),
            ("rest", Some("int")),
        ],
        "every Go parameter must bind with its type: {bound:?}"
    );
}

/// A destructured parameter owns no name of its own, so the slot holds one
/// load per bound name - and a nested pattern recurses through the load it
/// just emitted. A rest parameter binds its inner name, not `...name`.
#[test]
fn destructured_parameters_bind_the_names_inside_them() {
    use crate::ir::function::Instruction;

    let src = r#"
function run({ body: { name } }: any, [first]: string[], ...rest: string[]) {}
"#;
    let fns = lower_source("a.ts", src, "ts").unwrap();
    let ir = &fns["run"];
    assert_eq!(ir.parameters.len(), 3, "one slot per parameter");
    let rest = &ir.var_metadata[&ir.parameters[2]];
    assert_eq!(rest.source_name.as_deref(), Some("rest"));

    let mut loads: Vec<(String, String)> = Vec::new();
    let mut elements = 0;
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            match instr {
                Instruction::LoadField { dest, field, .. } => loads.push((
                    field.clone(),
                    ir.var_metadata[dest]
                        .source_name
                        .clone()
                        .unwrap_or_default(),
                )),
                Instruction::LoadElement { .. } => elements += 1,
                _ => {}
            }
        }
    }
    assert_eq!(
        loads,
        vec![
            // The intermediate is the flat form's `body` binding.
            ("body".to_string(), "body".to_string()),
            ("name".to_string(), "name".to_string()),
        ],
        "nested pattern must load each part: {loads:?}"
    );
    assert_eq!(elements, 1, "the array pattern loads its element");
}

fn keys(src: &str) -> Vec<String> {
    let fns = lower_source("t.ts", src, "ts").unwrap();
    let mut ks: Vec<String> = fns.keys().cloned().collect();
    ks.sort();
    ks
}

/// The pack's route-registration patterns extend the verb suffix list:
/// `.patch` is not in `known_route_verbs`, so an `app.patch(...)` arrow
/// handler only extracts under the pattern stem (`app.patch(`). Since
/// Phase 6.4 the patterns come from the seeded fact table (the pack),
/// not the language spec.
#[test]
fn route_registration_pattern_extracts_handler() {
    let src = r#"
import express from "express";
const app = express();
app.patch("/item", (req, res) => {
  res.send("ok");
});
"#;
    let (_, facts) = seeded_tables(["ts"]);
    let fns = lower_source_with_facts("t.ts", src, "ts", Some(&facts)).unwrap();
    let handlers: Vec<&String> = fns.keys().filter(|k| k.contains("handler@")).collect();
    assert!(!handlers.is_empty(), "app.patch handler missing: {fns:?}");
}

/// A single-file component never registers an HTTP route: `store.get(…)`
/// in a Vue script is a collection read, not an Express handler. File
/// kind comes from the framework model, so no separate allowlist is kept.
#[test]
fn component_calls_are_not_route_registrations() {
    let src = "<script>\nconst store = new Map()\nstore.get('/k', () => {})\n</script>\n";
    let fns = lower_source("src/App.vue", src, "vue").unwrap();
    assert!(
        fns.keys().all(|k| !k.contains("handler@")),
        "component call became a route handler: {fns:?}"
    );
}

/// Regression: `const r = runTool(cmd)` nested in a handler must NOT be
/// extracted as a phantom top-level function - the call already belongs
/// to the handler's IR, and the phantom fired policy checks twice under
/// a function name that exists nowhere in the source.
#[test]
fn nested_non_function_const_not_extracted() {
    let src = r#"
export function handler (cmd: string) {
  const r = runTool(cmd)
  return r
}
"#;
    let fns = lower_source("t.ts", src, "ts").unwrap();
    let mut ks: Vec<String> = fns.keys().cloned().collect();
    ks.sort();
    assert_eq!(ks, vec!["handler".to_string()], "phantom entries: {ks:?}");
    let handler = &fns["handler"];
    let has_run_tool = handler.blocks.values().any(|b| {
        b.instructions.iter().any(|i| {
            matches!(
                i,
                crate::ir::function::Instruction::CallStatic { func, .. } if func == "runTool"
            )
        })
    });
    assert!(has_run_tool, "the nested call must stay in the handler IR");
}

/// The anonymous `function` keyword token classifies as a Function node;
/// visiting it used to spawn an empty `<fn@N>` pseudo-function for every
/// declaration in the file.
#[test]
fn function_keyword_token_not_extracted() {
    let ks = keys(
        r#"
export function handler (cmd: string) {
  return runTool(cmd)
}
"#,
    );
    assert_eq!(ks, vec!["handler".to_string()], "phantom entries: {ks:?}");
}

/// A nested arrow const is extracted ONCE under its binding name; the
/// generic walker must not lower the same node again as `<fn@N>`.
#[test]
fn bound_arrow_lowered_exactly_once() {
    let ks = keys(
        r#"
export function handler (cmd: string) {
  const helper = (x) => db.execute(x)
  return helper(cmd)
}
"#,
    );
    assert_eq!(
        ks,
        vec!["handler".to_string(), "helper".to_string()],
        "expected exactly handler+helper, got: {ks:?}"
    );
}

/// Top-level arrow consts: one entry under the binding name, no twin.
#[test]
fn top_level_arrow_const_lowered_once() {
    let ks = keys(
        r#"
export const hash = (d: string) => db.execute(d)
"#,
    );
    assert_eq!(ks, vec!["hash".to_string()], "got: {ks:?}");
}

/// Route-registration handlers: lowered under the stable handler name
/// only, not again as a positional `<fn@N>` twin.
#[test]
fn route_handler_lowered_once() {
    let ks = keys(
        r#"
const app = makeApp()
app.get("/", (req: any, res: any) => open(res))
"#,
    );
    assert!(
        ks.iter().all(|k| !k.starts_with("<fn@")),
        "positional twin leaked: {ks:?}"
    );
}

/// Top-level non-function statics keep their pseudo-IR: the checker
/// layer asserts policy over allowlists/config objects defined here.
#[test]
fn top_level_static_still_extracted() {
    let ks = keys(
        r#"
const allowed = new Set(["http://a.example"])
export function handler () { return 1 }
"#,
    );
    assert!(ks.contains(&"allowed".to_string()), "got: {ks:?}");
    assert!(ks.contains(&"handler".to_string()), "got: {ks:?}");
}

/// A nameless module-scope function expression (IIFE) has no enclosing
/// lowered IR - it must still be extracted, or its body is never scanned.
#[test]
fn module_scope_iife_still_extracted() {
    let ks = keys(
        r#"
(function () { runTool(cmd) })()
export function handler () { return 1 }
"#,
    );
    assert!(
        ks.iter().any(|k| k.starts_with("<fn@")),
        "IIFE coverage lost: {ks:?}"
    );
    assert!(ks.contains(&"handler".to_string()), "got: {ks:?}");
}

/// Nested NAMED function declarations are kept: call sites inside the
/// enclosing function resolve to them via cross edges.
#[test]
fn nested_named_function_still_extracted() {
    let ks = keys(
        r#"
export function outer (cmd: string) {
  function inner (x: string) { return runTool(x) }
  return inner(cmd)
}
"#,
    );
    assert_eq!(
        ks,
        vec!["inner".to_string(), "outer".to_string()],
        "got: {ks:?}"
    );
}

// ── Vue SFC lowering (the `vue` spec blanks the template in place) ─────

const VUE_POSITIVE: &str = r#"<template>
  <div id="surface"></div>
</template>
<script setup lang="ts">
// FIXTURE: taint from a DOM location member into a code-execution sink.
function run() {
  const payload = location.hash;
  eval(payload);
}
</script>
<style scoped>
#surface { color: red; }
</style>
"#;

const VUE_NEGATIVE: &str = r#"<template>
  <div id="surface"></div>
</template>
<script setup lang="ts">
// FIXTURE (safe twin): the evaluated string is a compile-time literal, so
// no taint source reaches the sink.
function run() {
  eval("1 + 1");
}
</script>
<style scoped>
#surface { color: red; }
</style>
"#;

fn taint_findings(src: &str) -> Vec<crate::analysis::taint::engine::SinkFinding> {
    use crate::analysis::forward::ProgramSvfg;
    use crate::analysis::taint::config::TaintConfig;
    use crate::analysis::taint::engine::BackwardTaintEngine;
    use crate::ir::function::FunctionIR;
    use rustc_hash::FxHashMap;

    let fns = lower_source("probe.vue", src, "vue").expect("sfc must lower");
    let owned: Vec<FunctionIR> = fns.into_values().collect();
    let mut statics: FxHashMap<String, &FunctionIR> = FxHashMap::default();
    for ir in &owned {
        statics.insert(ir.name.clone(), ir);
    }
    let mut config = TaintConfig::default();
    config.sources.insert("location.hash".into());
    config.sinks.insert("eval".into());
    let prog = ProgramSvfg::new(&statics, &config);
    let mut engine = BackwardTaintEngine::new(&prog, &config);
    engine.run();
    engine.findings
}

/// The positive twin: a `.vue` script block taints `eval` from
/// `location.hash`. The blanked template must not lose, duplicate or
/// shift the finding: the sink span must still point INTO the script
/// body of the ORIGINAL file (the position contract).
#[test]
fn vue_sfc_script_taint_is_found() {
    use crate::analysis::taint::engine::BackwardVerdict;
    let findings = taint_findings(VUE_POSITIVE);
    let vuln: Vec<_> = findings
        .iter()
        .filter(|f| f.verdict == BackwardVerdict::Vulnerable)
        .collect();
    assert!(
        !vuln.is_empty(),
        "eval(location.hash) must alert: {findings:?}"
    );

    // Position contract: the sink span sits inside the `<script>` body
    // of the original SFC, not in blanked-out template/style bytes.
    let body = "eval(payload)";
    let expected = VUE_POSITIVE.find(body).expect("fixture shape");
    let span = vuln[0]
        .sink_span
        .expect("lowering must record the sink span");
    assert!(
        span.0 >= expected && span.0 <= expected + body.len(),
        "sink span {:?} must cover the eval call at byte {expected}",
        span
    );
}

/// The negative twin: the same sink, untainted argument, stays silent.
/// Template-only components with no script block lower to nothing at
/// all - never a phantom finding.
#[test]
fn vue_sfc_negative_stays_silent_and_template_only_lower_to_nothing() {
    let findings = taint_findings(VUE_NEGATIVE);
    let vuln: Vec<_> = findings
        .iter()
        .filter(|f| f.verdict == crate::analysis::taint::engine::BackwardVerdict::Vulnerable)
        .collect();
    assert!(
        vuln.is_empty(),
        "literal eval must stay silent: {findings:?}"
    );

    let template_only = "<template>\n  <button>go</button>\n</template>\n";
    let fns = lower_source("t.vue", template_only, "vue").unwrap();
    assert!(fns.is_empty(), "template-only SFC lowered: {fns:?}");
}
