// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The vote map a proposal pass fills: one entry per fact, its support, its
//! voting families and its independent shape cells.

use rustc_hash::FxHashMap;
use std::collections::BTreeSet;

use super::{shape, sink_role_for_metadata, vote_key, Candidate, Family};

/// One fact's votes: the candidate, how many families support it, which
/// families voted and the distinct shape cells (independent witnesses).
#[derive(Debug, Clone)]
pub(super) struct VoteEntry {
    pub(super) candidate: Candidate,
    pub(super) support: u32,
    pub(super) families: Vec<String>,
    pub(super) cells: BTreeSet<String>,
    cell_support: FxHashMap<String, u32>,
}

/// One candidate can draw evidence from at most this many distinct shapes.
/// The limit is per fact, so unrelated facts in one class/language do not
/// consume each other's evidence budget.
pub(super) const MAX_EVIDENCE_CELLS_PER_CANDIDATE: usize = 16;

/// Repeated examples of one candidate and one shape are one witness.
pub(super) const MAX_FAMILIES_PER_CANDIDATE_CELL: u32 = 3;

/// Add one family as evidence for one candidate fact.
///
/// Returns an error when this candidate has exhausted its evidence budget.
/// A rejected vote does not prevent this family from voting for other facts.
pub(super) fn record_vote(
    votes: &mut FxHashMap<String, VoteEntry>,
    key: &str,
    candidate: &Candidate,
    family_id: &str,
    cell_id: &str,
) -> Result<(), &'static str> {
    let entry = votes.entry(key.to_string()).or_insert_with(|| VoteEntry {
        candidate: candidate.clone(),
        support: 0,
        families: Vec::new(),
        cells: BTreeSet::new(),
        cell_support: FxHashMap::default(),
    });
    if entry.families.iter().any(|id| id == family_id) {
        return Ok(());
    }

    let cell_support = entry.cell_support.get(cell_id).copied().unwrap_or_default();
    if cell_support >= MAX_FAMILIES_PER_CANDIDATE_CELL {
        return Err("candidate already has enough voters from this shape cell");
    }
    if !entry.cells.contains(cell_id) && entry.cells.len() >= MAX_EVIDENCE_CELLS_PER_CANDIDATE {
        return Err("candidate already has enough independent shape cells");
    }

    entry.support += 1;
    entry.families.push(family_id.to_string());
    entry.cells.insert(cell_id.to_string());
    *entry.cell_support.entry(cell_id.to_string()).or_default() += 1;
    Ok(())
}

/// Enter author-declared facts (`facts.txt`) into the vote map. A declared
/// fact is only a hypothesis: the replay gate still has to prove it.
pub(super) fn add_declared(
    families: &[Family],
    declared: &[(String, Candidate)],
    votes: &mut FxHashMap<String, VoteEntry>,
    family_notes: &mut FxHashMap<String, Vec<String>>,
) {
    // it, and it enters the same vote map as a proposed candidate. It is
    // still only a hypothesis - the replay gate below decides, exactly as it
    // does for a fact the delta derived.
    for (fam_id, cand) in declared {
        let Some(family) = families.iter().find(|f| &f.id == fam_id) else {
            crate::output::errln!(
                "[facts] declared fact for unknown family `{fam_id}`: {} ignored",
                vote_key(cand)
            );
            continue;
        };
        // A declared sink states its slots; its role and label still come
        // from the class the family declares, exactly as a mined sink does -
        // the file says what the call is, the family says how it is reported.
        let cand = match cand {
            Candidate::Sink {
                call,
                package,
                dangerous,
                binding_args_safe,
                ..
            } => {
                let (role, label) = sink_role_for_metadata(&family.metadata)
                    .unwrap_or_else(|| ("other".to_string(), None));
                Candidate::Sink {
                    call: call.clone(),
                    package: package.clone(),
                    dangerous: dangerous.clone(),
                    role,
                    label,
                    binding_args_safe: *binding_args_safe,
                }
            }
            other => other.clone(),
        };
        let key = vote_key(&cand);
        let cell = shape::family_cell(family);
        if let Err(reason) = record_vote(votes, &key, &cand, fam_id, &cell.id) {
            family_notes
                .entry(fam_id.clone())
                .or_default()
                .push(format!("declared candidate quota: {key}: {reason}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::family::FamilyMetadata;
    use super::*;

    fn source(pattern: &str) -> Candidate {
        Candidate::Source {
            pattern: pattern.to_string(),
            package: None,
        }
    }

    fn key(candidate: &Candidate) -> String {
        super::super::vote_key(candidate)
    }

    #[test]
    fn distinct_facts_each_get_their_own_evidence_budget() {
        let mut votes = FxHashMap::default();
        for index in 0..(MAX_EVIDENCE_CELLS_PER_CANDIDATE + 1) {
            let candidate = source(&format!("source{index}"));
            let fact_key = key(&candidate);
            record_vote(
                &mut votes,
                &fact_key,
                &candidate,
                &format!("family{index}"),
                &format!("authz.missing|typescript|shape{index}"),
            )
            .expect("distinct candidate facts do not share a quota");
        }
        assert_eq!(votes.len(), MAX_EVIDENCE_CELLS_PER_CANDIDATE + 1);
        assert!(votes.values().all(|entry| entry.support == 1));
    }

    #[test]
    fn evidence_limit_applies_to_one_candidate_only() {
        let mut votes = FxHashMap::default();
        let candidate = source("custom_source");
        let fact_key = key(&candidate);
        for index in 0..MAX_EVIDENCE_CELLS_PER_CANDIDATE {
            record_vote(
                &mut votes,
                &fact_key,
                &candidate,
                &format!("family{index}"),
                &format!("shape{index}"),
            )
            .expect("candidate has room for this independent witness");
        }
        assert_eq!(
            record_vote(
                &mut votes,
                &fact_key,
                &candidate,
                "overflow-family",
                "overflow-shape",
            ),
            Err("candidate already has enough independent shape cells")
        );

        let other = source("another_source");
        let other_key = key(&other);
        record_vote(
            &mut votes,
            &other_key,
            &other,
            "other-family",
            "other-shape",
        )
        .expect("one fact reaching its limit does not block another fact");
        assert_eq!(votes.len(), 2);
    }

    #[test]
    fn repeated_shape_evidence_is_capped_per_candidate() {
        let mut votes = FxHashMap::default();
        let candidate = source("custom_source");
        let fact_key = key(&candidate);
        for index in 0..MAX_FAMILIES_PER_CANDIDATE_CELL {
            record_vote(
                &mut votes,
                &fact_key,
                &candidate,
                &format!("family{index}"),
                "same-shape",
            )
            .expect("same-cell witness remains below its cap");
        }
        assert_eq!(
            record_vote(
                &mut votes,
                &fact_key,
                &candidate,
                "extra-family",
                "same-shape",
            ),
            Err("candidate already has enough voters from this shape cell")
        );
        assert_eq!(votes[&fact_key].support, MAX_FAMILIES_PER_CANDIDATE_CELL);
        assert_eq!(votes[&fact_key].cells.len(), 1);
    }

    #[test]
    fn declared_facts_use_the_same_candidate_evidence_quota() {
        let families: Vec<Family> = (0..=MAX_FAMILIES_PER_CANDIDATE_CELL)
            .map(|index| Family {
                id: format!("family{index}"),
                positives: vec![(
                    "positive.ts".into(),
                    "function run(req) { return exec(req.query.cmd); }".into(),
                    "ts".into(),
                )],
                negatives: vec![(
                    "negative.ts".into(),
                    "function run(req) { return exec(escape(req.query.cmd)); }".into(),
                    "ts".into(),
                )],
                declared_check_call: None,
                metadata: FamilyMetadata {
                    class: Some("authz.missing".into()),
                    ..FamilyMetadata::default()
                },
            })
            .collect();
        let candidate = source("custom_source");
        let declared: Vec<(String, Candidate)> = families
            .iter()
            .map(|family| (family.id.clone(), candidate.clone()))
            .collect();
        let mut votes = FxHashMap::default();
        let mut family_notes = FxHashMap::default();

        add_declared(&families, &declared, &mut votes, &mut family_notes);

        let fact_key = key(&candidate);
        assert_eq!(votes[&fact_key].support, MAX_FAMILIES_PER_CANDIDATE_CELL);
        assert_eq!(family_notes["family3"].len(), 1);
        assert!(family_notes["family3"][0].contains("declared candidate quota"));
    }
}
