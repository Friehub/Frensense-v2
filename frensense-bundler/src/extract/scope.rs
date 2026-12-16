// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The call names a candidate is about.

use std::collections::BTreeSet;

use rustc_hash::FxHashMap;

use super::candidate::Candidate;
use super::gate::PreparedFamily;

/// Reverse index from a call/family to the prepared families a candidate can affect.
pub(super) struct FamilyScopeIndex {
    family_count: usize,
    by_id: FxHashMap<String, usize>,
    by_call: FxHashMap<String, Vec<usize>>,
}

impl FamilyScopeIndex {
    pub(super) fn from_prepared(prepared: &[PreparedFamily]) -> Self {
        Self::new(prepared.iter().map(|p| (p.id.as_str(), &p.calls)))
    }

    pub(super) fn new<'a>(
        families: impl IntoIterator<Item = (&'a str, &'a BTreeSet<String>)>,
    ) -> Self {
        let mut index = Self {
            family_count: 0,
            by_id: FxHashMap::default(),
            by_call: FxHashMap::default(),
        };
        for (family_index, (id, calls)) in families.into_iter().enumerate() {
            index.family_count += 1;
            index.by_id.insert(id.to_string(), family_index);
            for call in calls {
                index
                    .by_call
                    .entry(call.clone())
                    .or_default()
                    .push(family_index);
            }
        }
        index
    }

    pub(super) fn family_index(&self, id: &str) -> Option<usize> {
        self.by_id.get(id).copied()
    }

    /// Return affected family indices in prepared-family order.
    ///
    /// Voters are always included. An empty call list means the fact is
    /// shape-wide, so it must retain the full regression check.
    pub(super) fn relevant_indices(&self, calls: &[&str], voters: &[String]) -> Vec<usize> {
        if calls.is_empty() {
            return (0..self.family_count).collect();
        }

        let mut indices = BTreeSet::new();
        for voter in voters {
            if let Some(index) = self.family_index(voter) {
                indices.insert(index);
            }
        }
        for call in calls {
            if let Some(families) = self.by_call.get(*call) {
                indices.extend(families.iter().copied());
            }
        }
        indices.into_iter().collect()
    }
}

pub(super) fn initial_effective_flags(
    prepared: &[PreparedFamily],
    baseline_flags: &FxHashMap<String, (bool, bool)>,
) -> FxHashMap<String, (bool, bool)> {
    prepared
        .iter()
        .map(|p| {
            (
                p.id.clone(),
                baseline_flags.get(&p.id).copied().unwrap_or((false, false)),
            )
        })
        .collect()
}

/// Every call name the candidate's fact depends on: its trigger, its guard,
/// or the calls its requirements mention. A family whose variants never call
/// any of them cannot change its separation under the fact.
///
/// Empty means "no named call" (the integer-overflow prover rule fires on
/// allocation shapes), so every family has to be re-checked for regression.
pub(super) fn candidate_calls(cand: &Candidate) -> Vec<&str> {
    match cand {
        Candidate::Sink { call, .. } => vec![call.as_str()],
        Candidate::Source { pattern, .. } => vec![pattern.as_str()],
        Candidate::Propagator { call, .. } => vec![call.as_str()],
        Candidate::Sanitizer { call, .. } => vec![call.as_str()],
        Candidate::Check {
            call, unless_guard, ..
        } => match unless_guard {
            Some(g) => vec![call.as_str(), g.as_str()],
            None => vec![call.as_str()],
        },
        // Trigger plus every requirement's call names: a family whose
        // variants never touch any of them cannot change separation.
        Candidate::Policy { call, require, .. } => {
            let mut calls = vec![call.as_str()];
            for req in require {
                for name in req.call_names() {
                    if !calls.contains(&name) {
                        calls.push(name);
                    }
                }
            }
            calls
        }
        Candidate::MemoryContract { name, .. } => vec![name.as_str()],
        Candidate::WeakCrypto { fact } => vec![fact.call.as_str()],
        Candidate::IdorFinderSink { call, .. } => vec![call.as_str()],
        Candidate::GuardBypass { fact } => {
            let mut calls = Vec::new();
            for c in &fact.containment_callees {
                calls.push(c.as_str());
            }
            for s in &fact.credential_sinks {
                calls.push(s.as_str());
            }
            calls
        }
        Candidate::SchemaPolicy { fact } => {
            let mut calls = Vec::new();
            for b in &fact.builders {
                calls.push(b.as_str());
            }
            for e in &fact.enforcers {
                calls.push(e.as_str());
            }
            for k in &fact.bound_keywords {
                calls.push(k.as_str());
            }
            calls
        }
        // The prover rule fires on allocation shapes, not a named call:
        // empty = always relevant, every family re-checked for
        // regression under this fact.
        Candidate::IntegerOverflowRule { .. } => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_index_returns_only_call_matches_and_voters_in_order() {
        let family_calls = [
            ["query", "escape"]
                .into_iter()
                .map(str::to_string)
                .collect::<BTreeSet<_>>(),
            ["execute"].into_iter().map(str::to_string).collect(),
            ["query"].into_iter().map(str::to_string).collect(),
            BTreeSet::new(),
        ];
        let ids = ["family-a", "family-b", "family-c", "family-d"];
        let index = FamilyScopeIndex::new(
            ids.iter()
                .zip(&family_calls)
                .map(|(id, calls)| (*id, calls)),
        );

        assert_eq!(
            index.relevant_indices(&["query"], &["family-d".to_string()]),
            vec![0, 2, 3]
        );
        assert_eq!(
            index.relevant_indices(&[], &["family-b".to_string()]),
            vec![0, 1, 2, 3]
        );
    }
}
