// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::Family;
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;

/// The tables the consumer CLI will scan a family's files under: the
/// language specs of the family's own extensions, plus the embedded
/// default pack (Spec provenance - the CLI runner merges the same pack, so
/// gate and scan replay under identical baselines).
pub fn family_tables(f: &Family) -> (TaintConfig, FactTable) {
    let exts: Vec<&str> = f
        .positives
        .iter()
        .chain(f.negatives.iter())
        .map(|(_, _, ext)| ext.as_str())
        .collect();
    let (mut config, mut facts) =
        frensense_engine::analysis::taint::facts::tables_from_exts(exts.iter().copied());
    let pack_entries = crate::format::default_pack().learned_facts.as_slice();
    facts.merge(
        &frensense_engine::analysis::taint::facts::fact_table_from_entries_with(
            pack_entries,
            frensense_engine::analysis::taint::facts::Provenance::Spec,
        ),
    );
    // Phase 6.2: pack language-keyed sections, same layer and order as the
    // CLI runner's pack merge. Since Phase 6.2d they are the sole source of
    // the provider knowledge (the spec seed carries none), so gate and scan
    // stay in lockstep.
    frensense_engine::analysis::taint::facts::apply_language_entries(
        &mut config,
        &mut facts,
        pack_entries,
        &frensense_engine::analysis::taint::facts::languages_for_exts(exts),
    );
    // The pack's store-sink base kinds are facts too: gate and scan must see
    // the same hinted signatures, or the corpus learns what a scan refuses.
    facts.apply_sink_base_kinds(
        crate::format::default_pack()
            .sink_base_kinds
            .iter()
            .map(|s| (s.call.as_str(), s.package.as_deref(), s.kinds.as_slice())),
    );
    (config, facts)
}
