// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
use super::{Severity, SEVERITY_LABELS};

/// The shared vocabulary is exactly six labels: every one parses, and the
/// table and the parser can never disagree.
#[test]
fn every_published_label_parses() {
    assert_eq!(SEVERITY_LABELS.len(), 6);
    for label in SEVERITY_LABELS {
        assert!(
            Severity::parse_label(label).is_some(),
            "published label `{label}` must parse"
        );
    }
}

#[test]
fn labels_map_onto_the_three_tier_ladder() {
    let expected = [
        ("critical", Severity::Critical),
        ("high", Severity::Warning),
        ("medium", Severity::Warning),
        ("warning", Severity::Warning),
        ("low", Severity::Info),
        ("info", Severity::Info),
    ];
    for (label, tier) in expected {
        assert_eq!(Severity::parse_label(label), Some(tier), "label `{label}`");
    }
}

#[test]
fn parsing_is_case_and_whitespace_tolerant() {
    assert_eq!(
        Severity::parse_label(" Critical "),
        Some(Severity::Critical)
    );
    assert_eq!(Severity::parse_label("HIGH"), Some(Severity::Warning));
    assert_eq!(Severity::parse_label("\tLow\n"), Some(Severity::Info));
}

/// Unknown input is rejected rather than silently mapped to a tier:
/// callers decide whether that is an error or a documented fallback.
#[test]
fn unknown_labels_return_none_and_parse_falls_back_to_info() {
    assert_eq!(Severity::parse_label("bogus"), None);
    assert_eq!(Severity::parse_label(""), None);
    assert_eq!(Severity::parse_label("severity"), None);
    assert_eq!(Severity::parse("bogus"), Severity::Info);
    assert_eq!(Severity::parse("HIGH"), Severity::Warning);
    // Surrounding whitespace is not an unknown label.
    assert_eq!(Severity::parse_label(" warning "), Some(Severity::Warning));
}
