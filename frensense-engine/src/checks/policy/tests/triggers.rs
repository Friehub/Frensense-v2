// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Which call spellings a taught trigger selects.

use super::support::*;

/// Import-aliased Python trigger (`from billing import issue_refund as
/// refund`): the call site is spelled with the local alias; the check
/// taught at the shipped name must still fire on it.
#[test]
fn python_import_alias_trigger_matches_shipped_name() {
    use crate::checks::policy::PackageScope;
    use crate::graph::module::PackageImport;
    use rustc_hash::FxHashMap;

    let src = r#"
            from billing import issue_refund as refund

            def pay(amount):
                refund(amount)
            "#;
    let fns = lower_source("t.py", src, "py").unwrap();
    let irs: Vec<&'static FunctionIR> = fns
        .into_values()
        .map(|ir| -> &'static FunctionIR { Box::leak(Box::new(ir)) })
        .collect();
    let mut facts = FactTable::default();
    facts
        .learned_checks
        .push((wipe_check_at("issue_refund", None), Provenance::Learned));

    let mut fn_file = FxHashMap::default();
    fn_file.insert("pay".to_string(), "t.py".to_string());
    let mut imports = FxHashMap::default();
    imports.insert(
        "refund".to_string(),
        PackageImport {
            package: "billing".to_string(),
            symbol: Some("issue_refund".to_string()),
        },
    );
    let mut file_package_imports = FxHashMap::default();
    file_package_imports.insert("t.py".to_string(), imports);
    let scope = PackageScope {
        fn_file: &fn_file,
        file_package_imports: &file_package_imports,
    };

    let hits = policy::check_program_scoped(&irs, &facts, Some(&scope));
    assert_eq!(
        hits.len(),
        1,
        "alias-triggering call must match the taught shipped name: {:?}",
        hits
    );
    assert_eq!(hits[0].rule, "policy_wipe_without_owner");
}

#[test]
fn rust_path_qualified_trigger_matches_bare_vocabulary() {
    let mut facts = FactTable::default();
    facts.learned_checks.push((
        wipe_check_at("wipe_volume", Some("ensure_owner")),
        Provenance::Learned,
    ));

    let irs = rust_lower(RUST_QUALIFIED_POSITIVE);
    let hits = policy::check_program(&irs, &facts);
    assert_eq!(
        hits.len(),
        1,
        "qualified unguarded trigger must fire: {:?}",
        hits
    );
    assert_eq!(hits[0].rule, "policy_wipe_without_owner");

    let irs = rust_lower(RUST_QUALIFIED_NEGATIVE);
    let hits = policy::check_program(&irs, &facts);
    assert!(
        hits.is_empty(),
        "qualified trigger behind an executing guard must stay silent: {:?}",
        hits
    );
}

/// Full-callee qualification: a policy taught at a member path
/// (`payments.issue_refund`) matches trigger sites through their
/// written callee path, so an unrelated object sharing the bare verb
/// (`billing.issue_refund`) no longer fires. Bare-taught facts keep
/// matching through the last segment. The qualified guard name
/// (`user.can`) likewise matches its member-call sites.
#[test]
fn qualified_trigger_is_path_aware_bare_stays_verb_aware() {
    let qualified = |guards: Option<Vec<&str>>| -> PolicyFact {
        PolicyFact {
            package: None,
            rule: "policy_qualified_refund".into(),
            when_call: "payments.issue_refund".into(),
            require: guards
                .map(|gs| vec![PolicyRequirement::GuardCall { call: gs[0].into() }])
                .unwrap_or_default(),
            scope: PolicyScope::Function,
            message: "refund requires finance authorization".into(),
            severity: "high".into(),
        }
    };
    let mut facts = FactTable::default();
    facts
        .policy_facts
        .push((qualified(None), Provenance::Learned));

    const PY_MATCHED_PATH: &str = r#"
def pay(user, amount):
    payments.issue_refund(amount)
"#;
    const PY_OTHER_OBJECT: &str = r#"
def pay(user, amount):
    billing.issue_refund(amount)
"#;
    const PY_METHOD_OWNER: &str = r#"
def pay(self, amount):
    self.payments.issue_refund(amount)
"#;
    // Unguarded on the taught path: fires.
    let hits = policy::check_program(&py_lower(PY_MATCHED_PATH), &facts);
    assert_eq!(hits.len(), 1, "taught path, unguarded: {:?}", hits);
    // Bare fact semantics do not widen a qualified fact: the same
    // verb on a different object is NOT the taught trigger.
    let hits = policy::check_program(&py_lower(PY_OTHER_OBJECT), &facts);
    assert!(
        hits.is_empty(),
        "qualified fact must not collide on another object's verb: {:?}",
        hits
    );
    // A deeper owner of the same member stimulates through the
    // dotted-tail (`self.payments.issue_refund`).
    let hits = policy::check_program(&py_lower(PY_METHOD_OWNER), &facts);
    assert_eq!(
        hits.len(),
        1,
        "dotted-tail owner of the taught member still fires: {:?}",
        hits
    );

    // Qualified guard: `user.can` matches only its member-call sites.
    facts.policy_facts.clear();
    facts
        .policy_facts
        .push((qualified(Some(vec!["user.can"])), Provenance::Learned));

    const PY_MEMBER_GUARDED: &str = r#"
def pay(user, amount):
    if not user.can("refunds"):
        return
    payments.issue_refund(amount)
"#;
    const PY_BARE_GUARD: &str = r#"
def pay(user, amount):
    if not can("refunds"):
        return
    payments.issue_refund(amount)
"#;
    let hits = policy::check_program(&py_lower(PY_MEMBER_GUARDED), &facts);
    assert!(
        hits.is_empty(),
        "qualified guard matches its member-call site: {:?}",
        hits
    );
    let hits = policy::check_program(&py_lower(PY_BARE_GUARD), &facts);
    assert_eq!(
        hits.len(),
        1,
        "a bare same-verb guard is not the qualified taught helper: {:?}",
        hits
    );
}
