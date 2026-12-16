// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

mod baseline;
mod gate;
mod gate_checks;
mod proposals;

use super::{family_tables, Candidate, Family, LearnedFact};
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;

/// Full extraction: propose per family -> replay-gate -> merged learned table.
///
/// Production path: every family is proposed, baselined and gate-trialed
/// under exactly the language specs of its own files - the same tables the
/// consumer CLI builds for those files ([`family_tables`]). Harness/CLI
/// parity matters in both directions: a foreign-language rule must not
/// silence a positive during learning, and a foreign-language sanitizer
/// must not quiet a negative the CLI would flag.
pub fn extract_facts(families: &[Family]) -> (FactTable, Vec<LearnedFact>) {
    extract_facts_with(families, &family_tables)
}

/// Extraction under caller-supplied tables, identical for every family.
/// Unit tests use this to exercise the gate with synthetic vocabularies no
/// language spec declares; production goes through [`extract_facts`].
pub fn extract_facts_with_tables(
    families: &[Family],
    config: &TaintConfig,
    builtin: &FactTable,
) -> (FactTable, Vec<LearnedFact>) {
    extract_facts_with(families, &|_| (config.clone(), builtin.clone()))
}

fn extract_facts_with(
    families: &[Family],
    tables_for: &dyn Fn(&Family) -> (TaintConfig, FactTable),
) -> (FactTable, Vec<LearnedFact>) {
    extract_facts_with_declared(families, tables_for, &[])
}

/// `extract_facts_with` plus author-declared facts (`facts.txt`): each line
/// names the family that justifies the fact, and the fact enters the vote map
/// as that family's candidate. Declaration is not publication - the replay gate
/// still has to prove the family separates under it.
pub fn extract_facts_with_declared(
    families: &[Family],
    tables_for: &dyn Fn(&Family) -> (TaintConfig, FactTable),
    declared: &[(String, Candidate)],
) -> (FactTable, Vec<LearnedFact>) {
    let mut proposals = proposals::collect_proposals(families, tables_for, declared);
    let replay_baseline = baseline::prepare(families, &proposals.fam_tables, &mut proposals.cache);
    gate::run(families, proposals, replay_baseline)
}
