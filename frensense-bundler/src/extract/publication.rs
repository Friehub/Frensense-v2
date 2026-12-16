// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::{apply_candidate, Candidate, Family, LearnedFact};
use frensense_engine::analysis::taint::facts::FactTable;

/// Record a publishing decision: install the candidate in the pass table and
/// emit the bundle entry with its class scope and confirmation status.
///
/// Shared by the per-candidate gate and the joint pass, so a jointly published
/// fact is indistinguishable from a singly published one: a fact's provenance
/// is the gate that proved it, never which loop wrote it.
#[allow(clippy::too_many_arguments)]
pub(super) fn publish_fact(
    cand: &Candidate,
    support: u32,
    cells: u32,
    fams: &[String],
    families: &[Family],
    learned: &mut FactTable,
    published_cands: &mut Vec<Candidate>,
    published: &mut Vec<LearnedFact>,
) {
    apply_candidate(learned, cand);
    published_cands.push(cand.clone());
    let lang = fams.first().and_then(|id| {
        families
            .iter()
            .find(|f| &f.id == id)
            .and_then(|f| f.language())
    });
    // A learned sanitizer is scoped to the classes its voting families
    // declare. Union (deduplicated, sorted) so a fact proven by two families
    // covers both; the family on the wire is the first voter, for
    // `--show-suppressed` provenance.
    let mut classes: Vec<String> = fams
        .iter()
        .filter_map(|id| {
            families
                .iter()
                .find(|f| &f.id == id)
                .and_then(|f| f.metadata.class.clone())
        })
        .collect();
    classes.sort();
    classes.dedup();
    let family = fams.first().cloned();
    published.push(LearnedFact {
        entry: cand.to_learned_entry_scoped(lang),
        classes,
        family,
        support,
        cells,
        // Confirmation needs two independent witnesses. Two families that
        // share a shape cell are one witness, however many files they add.
        status: if cells >= 2 {
            "confirmed"
        } else {
            "provisional"
        }
        .into(),
        families: fams.to_vec(),
    });
}
/// Identity of a candidate in the vote map: one fact, one vote, however many
/// families proposed it.
pub(super) fn vote_key(c: &Candidate) -> String {
    match c {
        Candidate::Sink { call, package, .. } => match package {
            Some(p) => format!("sink:{p}:{call}"),
            None => format!("sink:{call}"),
        },
        Candidate::Source { pattern, package } => match package {
            Some(p) => format!("source:{p}:{pattern}"),
            None => format!("source:{pattern}"),
        },
        Candidate::Propagator { call, .. } => format!("propagator:{call}"),
        Candidate::Sanitizer {
            call,
            package,
            guard,
            ..
        } => match package {
            Some(p) => format!("san:{p}:{call}:{guard}"),
            None => format!("san:{call}:{guard}"),
        },
        Candidate::Check { rule, call, .. } => format!("check:{rule}:{call}"),
        Candidate::Policy { rule, call, .. } => format!("policy:{rule}:{call}"),
        Candidate::MemoryContract { name, .. } => format!("mem:{name}"),
        Candidate::WeakCrypto { fact } => format!(
            "weak_crypto:{}:{}:{:?}:{:?}",
            fact.rule_id, fact.call, fact.selector_slot, fact.language
        ),
        Candidate::GuardBypass { fact } => format!(
            "gb:{:?}:{:?}:{:?}",
            fact.containment_callees, fact.credential_sinks, fact.credential_params
        ),
        Candidate::IdorFinderSink { call, keys } => {
            format!("idor_sink:{call}:{}", keys.join(","))
        }
        Candidate::SchemaPolicy { fact } => format!(
            "sp:{:?}:{:?}:{:?}",
            fact.builders, fact.enforcers, fact.bound_keywords
        ),
        Candidate::IntegerOverflowRule { rule, .. } => format!("io_rule:{rule}"),
    }
}
