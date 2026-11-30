// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Shared fixtures for the policy-check tests.

pub(super) use crate::analysis::taint::facts::{
    FactTable, LearnedCheckFact, LearnedFactEntry, PolicyFact, PolicyRequirement, PolicyScope,
    Provenance,
};
pub(super) use crate::checks::policy;
pub(super) use crate::harness::lower_source;

pub(super) fn lower(src: &str) -> Vec<&'static FunctionIR> {
    let fns = lower_source("t.ts", src, "ts").unwrap();
    // Leak into static refs: check_program borrows IRs for its lifetime.
    fns.into_values()
        .map(|ir| -> &'static FunctionIR { Box::leak(Box::new(ir)) })
        .collect()
}

pub(super) use crate::ir::function::FunctionIR;

pub(super) fn legacy(guard: Option<&str>, range: Option<Vec<&str>>) -> LearnedCheckFact {
    LearnedCheckFact {
        rule: "policy_run_tool".into(),
        call: "runTool".into(),
        message: "tool executed without policy check".into(),
        severity: "warning".into(),
        unless_guard: guard.map(|g| g.to_string()),
        unless_range_check: range.map(|r| r.into_iter().map(String::from).collect()),
    }
}

/// The privileged-tool shape: `runTool` present without the
/// `checkPermission` helper = violation (positive); with it = compliant.
pub(super) const POSITIVE: &str = r#"
export function handler (cmd: string) {
  return runTool(cmd)
}
"#;
pub(super) const NEGATIVE: &str = r#"
export function handler (cmd: string) {
  if (!checkPermission(cmd)) return null
  return runTool(cmd)
}
"#;

pub(super) fn rust_lower(src: &str) -> Vec<&'static FunctionIR> {
    let fns = lower_source("t.rs", src, "rs").unwrap();
    fns.into_values()
        .map(|ir| -> &'static FunctionIR { Box::leak(Box::new(ir)) })
        .collect()
}

pub(super) fn wipe_check_at(call: &str, guard: Option<&str>) -> LearnedCheckFact {
    LearnedCheckFact {
        rule: "policy_wipe_without_owner".into(),
        call: call.to_string(),
        message: format!("{call} executed without owner check"),
        severity: "high".into(),
        unless_guard: guard.map(|g| g.to_string()),
        unless_range_check: None,
    }
}

pub(super) const RUST_QUALIFIED_POSITIVE: &str = r#"
pub(crate) fn wipe(vol: &Volume) {
    storage::ops::wipe_volume(vol);
}
"#;
pub(super) const RUST_QUALIFIED_NEGATIVE: &str = r#"
pub(crate) fn wipe(vol: &Volume) {
    ensure_owner(&vol);
    storage::ops::wipe_volume(vol);
}
"#;

/// Guard synonyms, engine side (WI-13 remainder): a RequireCall
/// `any_of` taught across family variants accepts every declared
/// spelling before the trigger - including a member-qualified inline
/// predicate (`user.can(...)`), which matches through its last
/// segment on the same last-segment rule every guard comparison
/// uses. Files guarded under an unrelated helper still fire.
pub(super) fn py_lower(src: &str) -> Vec<&'static FunctionIR> {
    let fns = lower_source("t.py", src, "py").unwrap();
    fns.into_values()
        .map(|ir| -> &'static FunctionIR { Box::leak(Box::new(ir)) })
        .collect()
}
