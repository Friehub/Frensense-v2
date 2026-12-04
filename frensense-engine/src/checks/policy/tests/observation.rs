// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! A policy finding names what fired: the call, the target it was given, the
//! requirement it failed and the rule's CWE (#243).
//!
//! `finding_kind=policy` said only that *a* policy reacted. These assert the
//! observation has enough to tell the reader which cookie and which flag.

use super::support::*;
use crate::checks::CheckerFinding;

const MISSING_SECURE: &str = r#"
def handler(request, response):
    v = request.args.get("v")
    response.set_cookie("sid", v)
    return response
"#;

const WRONG_SECURE: &str = r#"
def handler(response):
    response.set_cookie("sid", "v", secure=False)
    return response
"#;

const COMPLIANT: &str = r#"
def handler(response):
    response.set_cookie("sid", "v", secure=True)
    return response
"#;

/// Rule id of a shipped card, so the CWE resolves from the rule registry.
fn cookie_facts() -> FactTable {
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            rule: "cookie_secure_missing".into(),
            when_call: "set_cookie".into(),
            require: vec![PolicyRequirement::RequireNamedArgLiteral {
                name: "secure".into(),
                values: vec!["true".into()],
            }],
            scope: PolicyScope::Function,
            message: "Cookie is set without Secure=True.".into(),
            severity: "warning".into(),
            package: None,
        },
        Provenance::Spec,
    ));
    facts
}

fn findings(src: &str) -> Vec<CheckerFinding> {
    let fns = lower_source("t.py", src, "py").expect("python lowering");
    let irs: Vec<&'static FunctionIR> = fns
        .into_values()
        .map(|ir| -> &'static FunctionIR { Box::leak(Box::new(ir)) })
        .collect();
    policy::check_program(&irs, &cookie_facts())
}

fn param<'a>(f: &'a CheckerFinding, key: &str) -> Option<&'a str> {
    f.params
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

#[test]
fn names_the_call_the_target_and_the_missing_flag() {
    let hits = findings(MISSING_SECURE);
    assert_eq!(hits.len(), 1, "{hits:#?}");
    let f = &hits[0];
    assert!(
        param(f, "policy_call").is_some_and(|c| c.ends_with("set_cookie")),
        "the written callee must be named: {:?}",
        f.params
    );
    assert_eq!(
        param(f, "policy_target"),
        Some("sid"),
        "the cookie the call sets must be named: {:?}",
        f.params
    );
    assert_eq!(
        param(f, "policy_unmet"),
        Some("named_arg_missing"),
        "the failed requirement kind must be recorded: {:?}",
        f.params
    );
    assert_eq!(param(f, "policy_arg"), Some("secure"));
    assert_eq!(param(f, "policy_expected"), Some("true"));
}

#[test]
fn names_the_value_that_contradicts_the_requirement() {
    let hits = findings(WRONG_SECURE);
    assert_eq!(hits.len(), 1, "{hits:#?}");
    let f = &hits[0];
    assert_eq!(param(f, "policy_unmet"), Some("named_arg_value"));
    assert_eq!(param(f, "policy_arg"), Some("secure"));
    assert_eq!(
        param(f, "policy_value"),
        Some("False"),
        "the offending value must be recorded: {:?}",
        f.params
    );
}

#[test]
fn a_compliant_call_produces_no_parameters_to_read() {
    assert!(findings(COMPLIANT).is_empty());
}

#[test]
fn the_finding_carries_the_rules_cwe() {
    let hits = findings(MISSING_SECURE);
    assert_eq!(
        param(&hits[0], "cwe"),
        Some("CWE-614"),
        "a policy files under its rule card's CWE"
    );
}

#[test]
fn a_rule_without_a_card_resolves_no_cwe() {
    let facts = cookie_facts();
    let (shipped, _) = &facts.policy_facts[0];
    assert_eq!(shipped.cwe(), Some("CWE-614"));

    let unregistered = PolicyFact {
        rule: "insecure_cookie_flags".into(),
        ..shipped.clone()
    };
    assert_eq!(
        unregistered.cwe(),
        None,
        "an unregistered rule keeps its CWE from the bundle pattern overlay"
    );
}
