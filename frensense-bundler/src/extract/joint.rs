// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The joint-trial pass: publishing a sink and a sanitizer a family needs
//! together, neither of which separates the family alone.

use super::learn_report::CandidateReport;
use super::scope::FamilyScopeIndex;
use super::{apply_candidate, publish_fact, scope, Candidate, Family, LearnedFact, PreparedFamily};
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;
use rustc_hash::FxHashMap;

/// Publish the sink/sanitizer pairs that separate together, appending to the
/// learned table, the published list and the per-candidate report.
pub(super) struct Outputs<'a> {
    pub learned: &'a mut FactTable,
    pub published: &'a mut Vec<LearnedFact>,
    pub published_cands: &'a mut Vec<Candidate>,
    pub reports: &'a mut Vec<CandidateReport>,
}

pub(super) struct ReplayState<'a> {
    pub families: &'a [Family],
    pub prepared: &'a [PreparedFamily],
    pub fam_tables: &'a FxHashMap<String, (TaintConfig, FactTable)>,
    pub family_scope: &'a FamilyScopeIndex,
    pub effective_facts: &'a mut FxHashMap<String, FactTable>,
    pub effective_flags: &'a mut FxHashMap<String, (bool, bool)>,
}

pub(super) fn joint_pass(
    rejected: &[(String, Candidate, u32, u32, Vec<String>)],
    state: &mut ReplayState<'_>,
    out: &mut Outputs<'_>,
) {
    let mut jointed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut rejected_by_family: FxHashMap<String, (Vec<usize>, Vec<usize>)> = FxHashMap::default();
    for (candidate_index, (_, candidate, _, _, voters)) in rejected.iter().enumerate() {
        let is_sink = matches!(candidate, Candidate::Sink { .. });
        let is_sanitizer = matches!(candidate, Candidate::Sanitizer { .. });
        if !is_sink && !is_sanitizer {
            continue;
        }
        for voter in voters {
            let entry = rejected_by_family.entry(voter.clone()).or_default();
            if is_sink {
                entry.0.push(candidate_index);
            } else {
                entry.1.push(candidate_index);
            }
        }
    }

    let mut family_ids: Vec<String> = state.families.iter().map(|f| f.id.clone()).collect();
    family_ids.sort();
    for fam_id in &family_ids {
        let Some((sinks, sanitizers)) = rejected_by_family.get(fam_id) else {
            continue;
        };
        for sink_index in sinks {
            let Some((sink_key, sink, sink_support, sink_cells, sink_fams)) =
                rejected.get(*sink_index)
            else {
                continue;
            };
            for sanitizer_index in sanitizers {
                let Some((san_key, san, san_support, san_cells, san_fams)) =
                    rejected.get(*sanitizer_index)
                else {
                    continue;
                };
                if jointed.contains(sink_key) || jointed.contains(san_key) {
                    continue;
                }
                // A class-scoped sanitizer is mandatory in every path: the
                // engine would otherwise fall back to the legacy
                // cross-class cut.
                if let Candidate::Sanitizer { classes, .. } = san {
                    if classes.is_empty() {
                        continue;
                    }
                }
                let pair = [sink.clone(), san.clone()];
                let mut calls = scope::candidate_calls(sink);
                for call in scope::candidate_calls(san) {
                    if !calls.contains(&call) {
                        calls.push(call);
                    }
                }
                let Some(candidate_flags) = trial_pair(fam_id, &pair, &calls, state) else {
                    continue;
                };
                for (family_id, flags) in candidate_flags {
                    let Some((_, builtin)) = state.fam_tables.get(&family_id) else {
                        continue;
                    };
                    let effective = state
                        .effective_facts
                        .entry(family_id.clone())
                        .or_insert_with(|| builtin.clone());
                    for candidate in &pair {
                        apply_candidate(effective, candidate);
                    }
                    state.effective_flags.insert(family_id, flags);
                }
                for (cand, support, cells, fams) in [
                    (sink, *sink_support, *sink_cells, sink_fams),
                    (san, *san_support, *san_cells, san_fams),
                ] {
                    publish_fact(
                        cand,
                        support,
                        cells,
                        fams,
                        state.families,
                        out.learned,
                        out.published_cands,
                        out.published,
                    );
                }
                jointed.insert(sink_key.clone());
                jointed.insert(san_key.clone());
                for (key, other) in [(sink_key, san_key), (san_key, sink_key)] {
                    out.reports.push(CandidateReport {
                        key: key.clone(),
                        support: if key == sink_key {
                            *sink_support
                        } else {
                            *san_support
                        },
                        cells: if key == sink_key {
                            *sink_cells
                        } else {
                            *san_cells
                        },
                        voted_by: if key == sink_key {
                            sink_fams.clone()
                        } else {
                            san_fams.clone()
                        },
                        verdict: "published",
                        reason: Some(format!(
                            "joint trial with `{other}`: neither fact separates the family alone, \
                             the pair does"
                        )),
                    });
                }
            }
        }
    }
}

fn trial_pair(
    target_family: &str,
    pair: &[Candidate; 2],
    calls: &[&str],
    state: &ReplayState<'_>,
) -> Option<Vec<(String, (bool, bool))>> {
    let relevant_indices = state
        .family_scope
        .relevant_indices(calls, &[target_family.to_string()]);
    let mut separated = false;
    let mut candidate_flags = Vec::with_capacity(relevant_indices.len());
    for family_index in relevant_indices {
        let p = state.prepared.get(family_index)?;
        let (f_config, f_builtin) = state.fam_tables.get(&p.id)?;
        // Judge the pair against the family's baseline table, not the
        // accumulated `effective_facts`. Otherwise a fact published earlier
        // in the replay (a policy, another family's sink) can be the thing
        // that separates the family, and the pair's members publish as inert
        // passengers.
        let (base_pos, base_neg) = p.alert_flags(f_config, f_builtin);
        let mut trial = f_builtin.clone();
        for candidate in pair {
            apply_candidate(&mut trial, candidate);
        }
        let flags = p.alert_flags(f_config, &trial);
        candidate_flags.push((p.id.clone(), flags));
        if !base_neg && flags.1 {
            return None;
        }
        if p.id != target_family && base_pos && !(flags.0 && !flags.1) {
            return None;
        }
        if p.id == target_family && flags.0 && !flags.1 {
            separated = true;
        }
    }
    separated.then_some(candidate_flags)
}
