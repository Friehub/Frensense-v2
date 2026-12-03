// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::super::propose::propose_with_trace;
use super::super::trial_cache::TrialCache;
use super::super::{shape, vote_key, votes, Candidate, Family};
use crate::parallel;
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::{FactTable, PolicyRequirement, PolicyScope};
use rustc_hash::FxHashMap;

pub(super) struct Proposals {
    pub(super) fam_tables: FxHashMap<String, (TaintConfig, FactTable)>,
    pub(super) cache: TrialCache,
    pub(super) votes: FxHashMap<String, votes::VoteEntry>,
    pub(super) family_notes: FxHashMap<String, Vec<String>>,
}

pub(super) fn collect_proposals(
    families: &[Family],
    tables_for: &dyn Fn(&Family) -> (TaintConfig, FactTable),
    declared: &[(String, Candidate)],
) -> Proposals {
    // Each family's tables resolve once; the proposal pass, the baselines
    // and every gate trial all run under them.
    let fam_tables: FxHashMap<String, (TaintConfig, FactTable)> = families
        .iter()
        .map(|f| (f.id.clone(), tables_for(f)))
        .collect();
    let cache = TrialCache::from_env();

    // votes: candidate-key -> (candidate, support, families, shape cells).
    // `support` counts families, `cells` counts independent witnesses: two
    // families that differ only in names, literals or formatting are one
    // witness, so only the cell count may confirm a fact.
    let mut votes: FxHashMap<String, votes::VoteEntry> = FxHashMap::default();
    // Guard alternatives per `check:{rule}:{call}` key: families sharing a
    // trigger verb propose the check with the helper THEIR negatives use;
    // a union lets one fact accept every voting family's guard shape.
    let mut check_guards: FxHashMap<String, std::collections::BTreeSet<String>> =
        FxHashMap::default();

    // Pass 1: proposals per family (accumulate votes). The trace notes are
    // kept alongside so a family that teaches nothing can explain itself in
    // the learn report instead of the pipeline staying silent.
    // Proposals are per-family and read-only, so the pass runs across cores;
    // votes are folded below in family order, which keeps the sort input - and
    // therefore the bundle bytes - identical to a serial run.
    let mut family_notes: FxHashMap<String, Vec<String>> = FxHashMap::default();
    let proposals: Vec<(Vec<Candidate>, Vec<String>, shape::Cell)> =
        parallel::map_ordered(families, |f| {
            let (f_config, f_builtin) = &fam_tables[&f.id];
            let (cands, notes) = propose_with_trace(f, f_config, f_builtin);
            (cands, notes, shape::family_cell(f))
        });
    for (f, (cands, notes, cell)) in families.iter().zip(proposals) {
        family_notes.insert(f.id.clone(), notes);
        for c in cands {
            let key = vote_key(&c);
            if let Err(reason) = votes::record_vote(&mut votes, &key, &c, &f.id, &cell.id) {
                if let Some(entry) = family_notes.get_mut(&f.id) {
                    entry.push(format!("candidate quota: {key}: {reason}"));
                }
                continue;
            }

            // Collect the enforcement helpers for a possible guard union.
            if let Candidate::Check {
                unless_guard: Some(guard),
                ..
            } = &c
            {
                check_guards
                    .entry(key.clone())
                    .or_default()
                    .insert(guard.clone());
            }
        }
    }

    votes::add_declared(families, declared, &mut votes, &mut family_notes);

    // Guard-union consolidation: several families can propose the same
    // check fact with DIFFERENT enforcement helpers (each learned from its
    // own negatives). The legacy Check fact carries one helper, so the
    // first proposal won and the engine then alerted on twins whose guard
    // used one of the discarded names (registry/network guard variants).
    // When more than one guard name exists for a key, publish a
    // generalized Policy whose RequireCall accepts ANY of them executing
    // before the trigger.
    for (key, guards) in &check_guards {
        if guards.len() < 2 {
            continue;
        }
        let Some(entry) = votes.get_mut(key) else {
            continue;
        };
        let Some((rule, call, message, package)) = (match &entry.candidate {
            // A range-check modality cannot merge with the guard
            // disjunction (require lists are conjunctive): keep the
            // legacy fact intact.
            Candidate::Check {
                rule,
                call,
                message,
                package,
                unless_range_check: None,
                ..
            } => Some((rule.clone(), call.clone(), message.clone(), package.clone())),
            _ => None,
        }) else {
            continue;
        };
        entry.candidate = Candidate::Policy {
            rule,
            call,
            message,
            require: vec![PolicyRequirement::RequireCall {
                any_of: guards.iter().cloned().collect(),
            }],
            scope: PolicyScope::Function,
            package,
        };
    }

    Proposals {
        fam_tables,
        cache,
        votes,
        family_notes,
    }
}
