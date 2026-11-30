// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
use super::*;

#[test]
fn every_card_has_cwe_and_clean_id() {
    for c in all_cards() {
        assert!(!c.cwe.is_empty(), "{} has no CWE", c.id);
        for w in c.cwe {
            assert!(
                w.starts_with("CWE-") && w[4..].chars().all(|d| d.is_ascii_digit()),
                "{}: bad CWE {w}",
                c.id
            );
        }
        assert!(
            c.id.starts_with("taint.") || c.id.starts_with("check."),
            "{}",
            c.id
        );
        assert!(
            c.id.chars()
                .all(|ch| ch.is_ascii_lowercase() || ch == '.' || ch == '-'),
            "{} must be lowercase kebab",
            c.id
        );
        assert!(!c.title.is_empty() && !c.why.is_empty() && !c.fix.is_empty());
    }
}

#[test]
fn ids_are_unique() {
    let mut seen = std::collections::HashSet::new();
    for c in all_cards() {
        assert!(seen.insert(c.id), "duplicate card id {}", c.id);
    }
}

#[test]
fn unlabeled_sinks_still_resolve_a_cwe() {
    for role in [
        SinkRole::Execution,
        SinkRole::Resource,
        SinkRole::Storage,
        SinkRole::Crypto,
        SinkRole::Response,
        SinkRole::Validation,
        SinkRole::Xss,
        SinkRole::Other,
    ] {
        assert!(!taint_card(None, role, false).cwe.is_empty());
    }
}

#[test]
fn only_the_fallback_cards_are_generic() {
    let generic: Vec<&str> = all_cards()
        .filter(|c| c.is_generic())
        .map(|c| c.id)
        .collect();
    assert_eq!(generic, ["taint.injection", "taint.untrusted-data"]);
    for id in ["taint.sql-injection", "taint.ssrf", "check.weak-hash"] {
        assert!(!card_by_id(id).expect(id).is_generic(), "{id}");
    }
}

#[test]
fn historic_eval_slug_maps_to_code_injection() {
    assert_eq!(
        taint_card(Some("eval"), SinkRole::Execution, false).id,
        "taint.code-injection"
    );
}
