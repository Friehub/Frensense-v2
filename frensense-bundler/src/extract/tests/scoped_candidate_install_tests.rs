// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::prelude::*;
/// Gate/consumer parity for package-scoped sanitizers: `apply_candidate`
/// builds the replay-gate trial tables, so it must install a package-
/// scoped sanitizer under `(package, call)` ONLY — exactly like the
/// engine's load path (`apply_language_entries`). A universal alias here
/// would let the gate cut any receiver and approve facts whose strict
/// consumer semantics differ.
use crate::extract::{apply_candidate, Candidate};

#[test]
fn scoped_sanitizer_candidate_installs_no_universal_alias() {
    let mut table = FactTable::default();
    apply_candidate(
        &mut table,
        &Candidate::Sanitizer {
            call: "scrub".into(),
            package: Some("@acme/sanitize".into()),
            guard: false,
            classes: vec!["inj.sql".into()],
            family: Some("fixture".into()),
        },
    );
    assert!(
        table
            .scoped_sanitizer_facts
            .contains_key(&("class:inj.sql".to_string(), "scrub".to_string())),
        "the class-scoped entry must be installed under its class key"
    );
    assert!(
        table
            .scoped_sanitizer_facts
            .get(&("class:inj.sql".to_string(), "scrub".to_string()))
            .is_some_and(|fact| fact.package.as_deref() == Some("@acme/sanitize")),
        "the fact keeps its package qualification inside the class scope"
    );
    assert!(
        table.sanitizer_facts.get("scrub").is_none(),
        "a package-scoped sanitizer must not install a universal alias: \n             consumers load it origin-gated, so the gate must replay the same semantics"
    );
    assert!(
        !table
            .scoped_sanitizer_facts
            .contains_key(&("@acme/sanitize".to_string(), "scrub".to_string())),
        "the package slot is replaced by the class scope, not duplicated"
    );
}

#[test]
fn unscoped_sanitizer_candidate_keeps_its_class_scope() {
    let mut table = FactTable::default();
    apply_candidate(
        &mut table,
        &Candidate::Sanitizer {
            call: "scrub".into(),
            package: None,
            guard: false,
            classes: vec!["inj.sql".into()],
            family: Some("fixture".into()),
        },
    );
    assert!(
        table.sanitizer_facts.get("scrub").is_none(),
        "a class-scoped sanitizer must not stay universal"
    );
    assert!(
        table
            .scoped_sanitizer_facts
            .contains_key(&("class:inj.sql".to_string(), "scrub".to_string())),
        "an unpackage-qualified sanitizer keeps its class scope"
    );
}
