// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Which guard shapes satisfy a requirement.

use super::support::*;

#[test]
fn guard_synonym_union_accepts_member_qualified_predicate() {
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_issue_refund".into(),
            when_call: "issue_refund".into(),
            require: vec![PolicyRequirement::RequireCall {
                any_of: vec!["require_finance_role".into(), "user.can".into()],
            }],
            scope: PolicyScope::Function,
            message: "refund requires finance authorization".into(),
            severity: "high".into(),
        },
        Provenance::Learned,
    ));

    const PY_MEMBER_GUARDED: &str = r#"
def pay(user, amount):
    if not user.can("issue_refunds"):
        return
    payments.issue_refund(amount)
"#;
    const PY_UNRELATED_GUARD: &str = r#"
def pay(user, amount):
    audit_log(amount)
    payments.issue_refund(amount)
"#;
    const PY_UNGUARDED: &str = r#"
def pay(user, amount):
    payments.issue_refund(amount)
"#;

    let hits = policy::check_program(&py_lower(PY_MEMBER_GUARDED), &facts);
    assert!(
        hits.is_empty(),
        "member-qualified declared synonym guard suppresses: {:?}",
        hits
    );
    let hits = policy::check_program(&py_lower(PY_UNRELATED_GUARD), &facts);
    assert_eq!(
        hits.len(),
        1,
        "an unrelated helper is not one of the taught guards: {:?}",
        hits
    );
    let hits = policy::check_program(&py_lower(PY_UNGUARDED), &facts);
    assert_eq!(hits.len(), 1, "unguarded trigger fires: {:?}", hits);
}

/// Decorator-as-guard: a definition decorated with the taught helper
/// (`@ensure_owner`) enforces before ANY statement of the body, so a
/// trigger inside it is guarded with no guard call present - the
/// caller-side enforcement shape that otherwise fires as a false
/// positive (WI-08).
#[test]
fn decorator_guard_suppresses_policy_finding() {
    const PY_DECORATED_TRIGGER: &str = r#"
@ensure_owner
def wipe(vol):
    ops.wipe_volume(vol)
"#;
    const PY_UNDECORATED_TRIGGER: &str = r#"
def wipe(vol):
    ops.wipe_volume(vol)
"#;
    let mut facts = FactTable::default();
    facts.learned_checks.push((
        wipe_check_at("wipe_volume", Some("ensure_owner")),
        Provenance::Learned,
    ));

    let fns = lower_source("t.py", PY_DECORATED_TRIGGER, "py").unwrap();
    let irs: Vec<&'static FunctionIR> = fns
        .into_values()
        .map(|ir| -> &'static FunctionIR { Box::leak(Box::new(ir)) })
        .collect();
    let hits = policy::check_program(&irs, &facts);
    assert!(
        hits.is_empty(),
        "decorated definition is an entry guard that dominates every statement: {:?}",
        hits
    );

    let fns = lower_source("t.py", PY_UNDECORATED_TRIGGER, "py").unwrap();
    let irs: Vec<&'static FunctionIR> = fns
        .into_values()
        .map(|ir| -> &'static FunctionIR { Box::leak(Box::new(ir)) })
        .collect();
    let hits = policy::check_program(&irs, &facts);
    assert_eq!(
        hits.len(),
        1,
        "undecorated trigger must still fire: {:?}",
        hits
    );
    assert_eq!(hits[0].rule, "policy_wipe_without_owner");
}

/// The same rule expressed as a native PolicyFact must fire/suppress
/// identically: `from_legacy` is the lossless inverse.
#[test]
fn native_policy_matches_legacy_semantics() {
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_run_tool".into(),
            when_call: "runTool".into(),
            require: vec![PolicyRequirement::GuardCall {
                call: "checkPermission".into(),
            }],
            scope: PolicyScope::Function,
            message: "tool executed without policy check".into(),
            severity: "warning".into(),
        },
        Provenance::Learned,
    ));
    let pos = policy::check_program(&lower(POSITIVE), &facts);
    let neg = policy::check_program(&lower(NEGATIVE), &facts);
    assert_eq!(pos.len(), 1, "native positive must fire: {:?}", pos);
    assert!(
        neg.is_empty(),
        "native negative must stay silent: {:?}",
        neg
    );
}

/// Shipping BOTH shapes of the same rule must not double-fire.
#[test]
fn legacy_suppressed_when_native_policy_exists() {
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_run_tool".into(),
            when_call: "runTool".into(),
            require: vec![PolicyRequirement::GuardCall {
                call: "checkPermission".into(),
            }],
            scope: PolicyScope::Function,
            message: "tool executed without policy check".into(),
            severity: "warning".into(),
        },
        Provenance::Learned,
    ));
    facts
        .learned_checks
        .push((legacy(Some("checkPermission"), None), Provenance::Learned));
    let hits = policy::check_program(&lower(POSITIVE), &facts);
    assert_eq!(
        hits.len(),
        1,
        "same rule in both shapes must fire once: {:?}",
        hits
    );
}

/// Function-scope enforcement is SPATIAL: a guard call that runs only
/// on one branch does not dominate the trigger, so it enforces nothing
/// and the policy must still fire.
#[test]
fn non_dominating_guard_still_fires() {
    let src = r#"
export function handler (cmd: string, doAudit: boolean) {
  if (doAudit) {
    checkPermission(cmd)
  }
  return runTool(cmd)
}
"#;
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_run_tool".into(),
            when_call: "runTool".into(),
            require: vec![PolicyRequirement::GuardCall {
                call: "checkPermission".into(),
            }],
            scope: PolicyScope::Function,
            message: "tool executed without policy check".into(),
            severity: "warning".into(),
        },
        Provenance::Learned,
    ));
    let hits = policy::check_program(&lower(src), &facts);
    assert_eq!(
        hits.len(),
        1,
        "conditional guard cannot enforce the trigger: {:?}",
        hits
    );
}

/// Same block, guard AFTER the trigger: the check runs after the
/// privileged call, too late to enforce it - must fire.
#[test]
fn guard_after_trigger_in_same_block_fires() {
    let src = r#"
export function handler (cmd: string) {
  runTool(cmd)
  checkPermission(cmd)
}
"#;
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_run_tool".into(),
            when_call: "runTool".into(),
            require: vec![PolicyRequirement::GuardCall {
                call: "checkPermission".into(),
            }],
            scope: PolicyScope::Function,
            message: "tool executed without policy check".into(),
            severity: "warning".into(),
        },
        Provenance::Learned,
    ));
    let hits = policy::check_program(&lower(src), &facts);
    assert_eq!(
        hits.len(),
        1,
        "guard executing after the trigger enforces nothing: {:?}",
        hits
    );
}

/// Regression: `const r = runTool(cmd)` nested in a handler must not be
/// re-extracted by the harness as a phantom top-level function - that
/// produced a second, spurious policy hit attributed to a function that
/// exists nowhere in the source.
#[test]
fn nested_const_call_fires_policy_exactly_once() {
    let src = r#"
export function handler (cmd: string) {
  const r = runTool(cmd)
  return r
}
"#;
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_run_tool".into(),
            when_call: "runTool".into(),
            require: vec![PolicyRequirement::GuardCall {
                call: "checkPermission".into(),
            }],
            scope: PolicyScope::Function,
            message: "tool executed without policy check".into(),
            severity: "warning".into(),
        },
        Provenance::Learned,
    ));
    let hits = policy::check_program(&lower(src), &facts);
    assert_eq!(
        hits.len(),
        1,
        "nested const must not double-fire policy: {:?}",
        hits
    );
    assert_eq!(hits[0].function, "handler");
}
