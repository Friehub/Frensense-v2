// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for `registry.rs`, kept beside it so the module stays readable.

use super::*;
use rustc_hash::FxHashSet;

/// Ids identify classes: two checks sharing one would make per-class
/// stats and gating ambiguous.
#[test]
fn ids_are_unique_and_non_empty() {
    let registry = default_registry();
    let mut seen: FxHashSet<&'static str> = FxHashSet::default();
    for check in registry.checks() {
        let id = check.id();
        assert!(!id.is_empty(), "check id must not be empty");
        assert!(seen.insert(id), "duplicate check id: {id}");
    }
}

/// The driver has two passes; a registry missing either scope silently
/// drops that whole class of findings.
#[test]
fn registry_covers_both_scopes() {
    let registry = default_registry();
    assert!(
        registry.checks().any(|c| c.scope() == CheckScope::Program),
        "no program-scoped check registered"
    );
    assert!(
        registry.checks().any(|c| c.scope() == CheckScope::Function),
        "no function-scoped check registered"
    );
}

/// Pins the composition: adding a check class is a deliberate edit to
/// `default_registry`, not an accident.
#[test]
fn default_registry_has_expected_size() {
    assert_eq!(default_registry().len(), 13);
    assert!(!default_registry().is_empty());
}

/// A function-scoped check must never be handed a context without a
/// subject; the accessor fails loudly rather than scanning `None`.
#[test]
#[should_panic(expected = "function-scoped check ran without a current function")]
fn ir_accessor_requires_a_current_function() {
    let irs: Vec<&FunctionIR> = Vec::new();
    let facts = FactTable::default();
    let summaries = MemorySummaryRegistry::default();
    let ctx = CheckContext {
        irs: &irs,
        current: None,
        prog: None,
        facts: &facts,
        pkg_scope: None,
        summaries: &summaries,
    };
    let _ = ctx.ir();
}

struct PanickingFunctionCheck;
impl NonDataflowCheck for PanickingFunctionCheck {
    fn id(&self) -> &'static str {
        "panicking_check"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, _ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        panic!("intentional check panic");
    }
}

struct HealthyFunctionCheck;
impl NonDataflowCheck for HealthyFunctionCheck {
    fn id(&self) -> &'static str {
        "healthy_check"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        vec![CheckerFinding {
            function: ctx.ir().name.clone(),
            rule: "HEALTHY_RULE".into(),
            message: "all good".into(),
            params: Vec::new(),
            span: None,
            severity: "warning".into(),
            provenance: crate::analysis::taint::facts::Provenance::Spec,
        }]
    }
}

#[test]
fn check_failure_is_isolated_and_recorded() {
    static PANICKING: PanickingFunctionCheck = PanickingFunctionCheck;
    static HEALTHY: HealthyFunctionCheck = HealthyFunctionCheck;
    static CHECKS: &[&'static dyn NonDataflowCheck] = &[&PANICKING, &HEALTHY];

    let registry = CheckRegistry::from_slice(CHECKS);
    let ir = FunctionIR::new("target_fn".into());
    let irs = vec![&ir];
    let facts = FactTable::default();

    let (findings, telemetry) =
        crate::checks::check_all_with_registry_and_telemetry(&registry, irs, &facts, None, None);

    // Healthy check finding should still be emitted:
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "HEALTHY_RULE");

    // Telemetry should record both checks, panicking check having Panicked outcome:
    assert_eq!(telemetry.len(), 2);
    let panic_tel = telemetry
        .iter()
        .find(|t| t.id == "panicking_check")
        .unwrap();
    match &panic_tel.outcome {
        crate::telemetry::CheckOutcome::Panicked(msg) => {
            assert!(msg.contains("intentional check panic"));
        }
        _ => panic!("expected Panicked outcome"),
    }
    let healthy_tel = telemetry.iter().find(|t| t.id == "healthy_check").unwrap();
    assert!(matches!(
        healthy_tel.outcome,
        crate::telemetry::CheckOutcome::Ok
    ));
    assert_eq!(healthy_tel.findings, 1);
}
