// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

/// The committed asset must be exactly what the generator produces.
/// On failure run:
/// `cargo test -p frensense-bundler regenerate_default_pack_asset -- --ignored`
#[test]
fn committed_asset_matches_generated_bytes() {
    assert_eq!(
        build_default_bundle(),
        default_bundle_bytes(),
        "assets/frensense-default.frc is out of date; run regenerate_default_pack_asset"
    );
}

/// Regenerate the committed asset from the current bootstrap tables.
#[test]
#[ignore = "writes the committed asset; run explicitly when tables change"]
fn regenerate_default_pack_asset() {
    let bytes = build_default_bundle();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join("frensense-default.frc");
    std::fs::create_dir_all(path.parent().expect("asset dir")).expect("create asset dir");
    std::fs::write(&path, &bytes).expect("write asset");

    let bundler_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("parent dir")
        .join("frensense-bundler")
        .join("assets")
        .join("frensense-default.frc");
    if let Some(parent) = bundler_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&bundler_path, &bytes);
}

#[test]
fn default_pack_round_trips_with_expected_entries() {
    let pack = default_pack();
    assert!(pack.patterns.is_empty());
    assert!(pack.policy_pack.is_empty());
    assert!(!pack.learned_facts.is_empty());
    let has = |pred: fn(&LearnedFactEntry) -> bool| pack.learned_facts.iter().any(pred);
    assert!(has(|e| matches!(e, LearnedFactEntry::GuardBypass(_))));
    assert!(has(|e| matches!(e, LearnedFactEntry::SchemaPolicy(_))));
    assert!(has(|e| matches!(
        e,
        LearnedFactEntry::IntegerOverflowRule { .. }
    )));
    assert!(has(|e| matches!(
        e,
        LearnedFactEntry::MemoryContract { .. }
    )));
    assert!(has(|e| matches!(e, LearnedFactEntry::Hints { .. })));
    assert!(has(|e| matches!(
        e,
        LearnedFactEntry::WeakPrimitiveRule { .. }
    )));
    assert!(has(|e| matches!(
        e,
        LearnedFactEntry::InsecureConfigRule { .. }
    )));
    assert!(has(|e| matches!(e, LearnedFactEntry::KeySizeRule { .. })));
    assert!(has(|e| matches!(
        e,
        LearnedFactEntry::LanguageAmbiguousVerbs { .. }
    )));
    assert!(has(|e| matches!(
        e,
        LearnedFactEntry::SuspiciousHashWrappers { .. }
    )));
    assert!(has(|e| matches!(e, LearnedFactEntry::BufferBuiltin { .. })));
}

#[test]
fn pack_entries_apply_with_spec_provenance() {
    let spec = fact_table_from_entries_with(&default_pack_entries(), Provenance::Spec);
    assert!(spec
        .containment_callees
        .values()
        .all(|p| *p == Provenance::Spec));
    assert!(spec
        .schema_builders
        .values()
        .all(|p| *p == Provenance::Spec));
    assert!(spec
        .integer_overflow_rules
        .iter()
        .all(|(_, p)| *p == Provenance::Spec));

    let learned = fact_table_from_entries(&default_pack_entries());
    assert!(learned
        .containment_callees
        .values()
        .all(|p| *p == Provenance::Learned));
    assert!(learned
        .integer_overflow_rules
        .iter()
        .all(|(_, p)| *p == Provenance::Learned));
}
