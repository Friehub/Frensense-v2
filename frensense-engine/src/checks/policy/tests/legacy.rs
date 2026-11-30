// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The `unless_guard` policy form, and the guard it needs.

use super::support::*;

#[test]
fn legacy_guard_check_fires_on_positive() {
    let mut facts = FactTable::default();
    facts
        .learned_checks
        .push((legacy(Some("checkPermission"), None), Provenance::Learned));
    let irs = lower(POSITIVE);
    let hits = policy::check_program(&irs, &facts);
    assert_eq!(hits.len(), 1, "positive must fire: {:?}", hits);
    assert_eq!(hits[0].rule, "policy_run_tool");
}

#[test]
fn legacy_guard_check_stays_silent_on_negative() {
    let mut facts = FactTable::default();
    facts
        .learned_checks
        .push((legacy(Some("checkPermission"), None), Provenance::Learned));
    let irs = lower(NEGATIVE);
    let hits = policy::check_program(&irs, &facts);
    assert!(
        hits.is_empty(),
        "guarded negative must stay silent: {:?}",
        hits
    );
}
