// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Fact extraction from positive/negative corpus pairs (§9).
//!
//! Replaces the old shape/fingerprint pipeline. For every corpus family:
//!
//! 1. Scan positives and negatives through the **shared engine harness**
//!    (`engine::data_flow::scan`) under the language specs of the family's
//!    own extensions - exactly the tables the consumer CLI scans with.
//! 2. Compute the delta: sink/sanitizer candidates from how taint moves (or
//!    fails to move) through each variant.
//! 3. **Replay gate**: apply candidate facts, re-scan the family; publish a
//!    fact only if the family separates (positives alert, negatives don't)
//!    and no other family's negatives newly alert.
//! 4. Publish with `support` = number of variants that voted. support >= 2 is
//!    `confirmed`, otherwise `provisional`.

pub mod call_analysis;
pub mod candidate;
pub mod facts_file;
pub mod family;
pub mod gate;
mod learn_report;
pub mod metadata;
pub mod noise;
pub mod propose;
mod shape;
mod trial_cache;

#[cfg(test)]
mod expect_identity_tests;
#[cfg(test)]
pub mod tests;

use rustc_hash::FxHashMap;

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::analysis::taint::facts::{PolicyRequirement, PolicyScope};

pub use call_analysis::{
    collect_calls, cross_function_helper, defined_function_names, extract_call_arg_literals,
    variant_has_range_check_on_call, CallShape,
};
pub use candidate::{apply_candidate, fact_key, Candidate};
pub use facts_file::DeclaredFact;
pub use family::{group_families, Family, FamilyMetadata, LearnedFact};
pub use gate::{alerts, alerts_with_cwe, scan_variant, separates, PreparedFamily};
pub use noise::{guard_priority, is_exception_name, looks_taint_relevant};
pub use propose::{propose, propose_with_trace};

/// The sink role and label slug a family's declaration implies.
///
/// A learned sink is published without a class of its own, and pack sanitizers
/// are role-gated, so the role has to come from what the family declared: its
/// `class:` (a `bug_classes.json` id) or, failing that, its `cwe:`. Both are
/// resolved through the card table the reporting path uses, so a sink cannot
/// be classified one way by the gate and another by the CLI. `None` means the
/// family names no resolvable class, and the sink stays unclassified rather
/// than guessing a role.
pub fn sink_role_for_metadata(meta: &FamilyMetadata) -> Option<(String, Option<String>)> {
    let resolved = meta
        .class
        .as_deref()
        .and_then(frensense_lang::rule_card::taint_class_for_class_id)
        .or_else(|| {
            meta.cwe
                .as_deref()
                .and_then(frensense_lang::rule_card::taint_class_for_cwe)
        })?;
    Some((resolved.0.tag().to_string(), Some(resolved.1.to_string())))
}

use learn_report::{emit_learn_report, Baseline, CandidateReport};
use trial_cache::TrialCache;

use crate::parallel;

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

/// Record a publishing decision: install the candidate in the pass table and
/// emit the bundle entry with its class scope and confirmation status.
///
/// Shared by the per-candidate gate and the joint pass, so a jointly published
/// fact is indistinguishable from a singly published one: a fact's provenance
/// is the gate that proved it, never which loop wrote it.
#[allow(clippy::too_many_arguments)]
fn publish_fact(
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
fn vote_key(c: &Candidate) -> String {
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
            "weak_crypto:{}:{}:{:?}",
            fact.rule_id, fact.call, fact.selector_slot
        ),
        Candidate::GuardBypass { fact } => format!(
            "gb:{:?}:{:?}:{:?}",
            fact.containment_callees, fact.credential_sinks, fact.credential_params
        ),
        Candidate::SchemaPolicy { fact } => format!(
            "sp:{:?}:{:?}:{:?}",
            fact.builders, fact.enforcers, fact.bound_keywords
        ),
        Candidate::IntegerOverflowRule { rule, .. } => format!("io_rule:{rule}"),
    }
}

fn extract_facts_with(
    families: &[Family],
    tables_for: &dyn Fn(&Family) -> (TaintConfig, FactTable),
) -> (FactTable, Vec<LearnedFact>) {
    extract_facts_with_declared(families, tables_for, &[])
}

/// [`extract_facts_with`] plus author-declared facts (`facts.txt`): each line
/// names the family that justifies the fact, and the fact enters the vote map
/// as that family's candidate. Declaration is not publication - the replay gate
/// still has to prove the family separates under it.
pub fn extract_facts_with_declared(
    families: &[Family],
    tables_for: &dyn Fn(&Family) -> (TaintConfig, FactTable),
    declared: &[(String, Candidate)],
) -> (FactTable, Vec<LearnedFact>) {
    // Each family's tables resolve once; the proposal pass, the baselines
    // and every gate trial all run under them.
    let fam_tables: FxHashMap<String, (TaintConfig, FactTable)> = families
        .iter()
        .map(|f| (f.id.clone(), tables_for(f)))
        .collect();
    let mut cache = TrialCache::from_env();

    // votes: candidate-key -> (candidate, support, families, shape cells).
    // `support` counts families, `cells` counts independent witnesses: two
    // families that differ only in names, literals or formatting are one
    // witness, so only the cell count may confirm a fact.
    let mut votes: FxHashMap<
        String,
        (
            Candidate,
            u32,
            Vec<String>,
            std::collections::BTreeSet<String>,
        ),
    > = FxHashMap::default();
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
    // Diversity quota: a family beyond the cap for its shape cell (or for its
    // class in this language) is a duplicate witness. It keeps its baseline
    // evidence and appears in the learn report, but it does not vote.
    let cells: Vec<shape::Cell> = proposals.iter().map(|(_, _, cell)| cell.clone()).collect();
    let quota = shape::quota_exclusions(families, &cells);
    for (f, (cands, notes, cell)) in families.iter().zip(proposals) {
        family_notes.insert(f.id.clone(), notes);
        if let Some(reason) = quota.get(&f.id) {
            if let Some(entry) = family_notes.get_mut(&f.id) {
                entry.push(format!("quota: {reason}; this family does not vote"));
            }
            continue;
        }
        for c in cands {
            let key = vote_key(&c);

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
            let entry = votes
                .entry(key)
                .or_insert_with(|| (c, 0, Vec::new(), std::collections::BTreeSet::new()));
            entry.1 += 1;
            if !entry.2.contains(&f.id) {
                entry.2.push(f.id.clone());
            }
            entry.3.insert(cell.id.clone());
        }
    }

    // Declarative facts: a `facts.txt` line names the family that justifies
    // it, and it enters the same vote map as a proposed candidate. It is
    // still only a hypothesis - the replay gate below decides, exactly as it
    // does for a fact the delta derived.
    for (fam_id, cand) in declared {
        let Some(family) = families.iter().find(|f| &f.id == fam_id) else {
            eprintln!(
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
        let entry = votes.entry(key).or_insert_with(|| {
            (
                cand.clone(),
                0,
                Vec::new(),
                std::collections::BTreeSet::new(),
            )
        });
        entry.1 += 1;
        if !entry.2.contains(fam_id) {
            entry.2.push(fam_id.clone());
        }
        entry.3.insert(cell.id.clone());
    }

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
        let Some((rule, call, message, package)) = (match &entry.0 {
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
        entry.0 = Candidate::Policy {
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

    // Pass 2: replay gate. Every family is lowered once up front, under
    // that family's own seeded tables (spec + default pack) so gate
    // lowering and CLI lowering see the same pack vocabulary; each
    // candidate trial then re-runs only the taint engine + checker per
    // family (no re-lowering). Baseline separation is measured under each
    // family's own language tables; a candidate fact must be validated by
    // at least one voting family that separates under it, and must NOT
    // break any family that separated at baseline nor newly-noise any
    // family whose baseline negative was clean. Only families whose
    // baseline negative ALREADY alerts are exempt from the regression
    // check: their noise predates the fact and gating on it would reject
    // every fact.
    let prepared: Vec<PreparedFamily> = parallel::map_ordered(families, |f| {
        let Some((_, facts)) = fam_tables.get(&f.id) else {
            eprintln!("[facts] skip family {}: no seeded tables", f.id);
            return None;
        };
        match PreparedFamily::new(f, facts) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("[facts] skip family {}: {e}", f.id);
                None
            }
        }
    })
    .into_iter()
    .flatten()
    .collect();

    // Baseline per family under its own language tables: both alert flags,
    // not just the boolean verdict, so every report line can say whether
    // the positive is silent or the negative is noisy.
    // Baseline verdicts are a pure function of (family sources, language
    // tables), so they survive across builds exactly like trial verdicts.
    // Misses are scanned across cores; hits never touch the engine.
    let mut baseline_flags: FxHashMap<String, (bool, bool)> = FxHashMap::default();
    let mut to_scan: Vec<(&PreparedFamily, String)> = Vec::new();
    for p in &prepared {
        let key = format!("baseline|{}", p.source_hash);
        match cache.get(&key) {
            Some(flags) => {
                baseline_flags.insert(p.id.clone(), flags);
            }
            None => to_scan.push((p, key)),
        }
    }
    let scanned: Vec<(&PreparedFamily, String, (bool, bool))> =
        parallel::map_ordered(&to_scan, |(p, key)| {
            let (f_config, f_builtin) = &fam_tables[&p.id];
            (*p, key.clone(), p.alert_flags(f_config, f_builtin))
        });
    for (p, key, flags) in scanned {
        cache.put(key, flags);
        baseline_flags.insert(p.id.clone(), flags);
    }
    let baselines: Vec<(String, Baseline)> = prepared
        .iter()
        .map(|p| {
            let (pos_alerts, neg_alerts) =
                baseline_flags.get(&p.id).copied().unwrap_or((false, false));
            (
                p.id.clone(),
                Baseline {
                    positive_alerts: pos_alerts,
                    negative_alerts: neg_alerts,
                    separates: pos_alerts && !neg_alerts,
                },
            )
        })
        .collect();
    let mut baseline: FxHashMap<String, Baseline> = FxHashMap::default();
    for (id, entry) in baselines {
        baseline.insert(id, entry);
    }
    if std::env::var("FXDBG").is_ok() {
        for p in &prepared {
            if let Some(b) = baseline.get(&p.id) {
                eprintln!(
                    "[facts] family {}: baseline positive_alerts={} negative_alerts={} separates={}",
                    p.id, b.positive_alerts, b.negative_alerts, b.separates
                );
            }
        }
    }

    let mut learned = FactTable::default();
    let mut published: Vec<LearnedFact> = Vec::new();

    // Deterministic gate order: `votes` is an `FxHashMap`, and its
    // iteration order decides equal-key tie-breaks downstream. Sort by
    // gate tier, then key, so bundle bytes never depend on hasher layout
    // or insertion history. The tier puts pest controllers first: a
    // sanitizer that silences findings must be learned before any
    // check/policy is trialed, or the regression gate measures noise
    // against a context that the final bundle will never scan.
    let mut ordered_votes: Vec<(
        String,
        Candidate,
        u32,
        Vec<String>,
        std::collections::BTreeSet<String>,
    )> = votes
        .into_iter()
        .map(|(key, (cand, support, fams, cells))| (key, cand, support, fams, cells))
        .collect();
    ordered_votes.sort_by(|a, b| {
        let tier = |key: &str| {
            if key.starts_with("san:") || key.starts_with("source:") {
                0
            } else if key.starts_with("sink:") {
                1
            } else {
                2
            }
        };
        tier(&a.0).cmp(&tier(&b.0)).then_with(|| a.0.cmp(&b.0))
    });
    // Sink candidates that separate their voting family, per family. Two
    // different shapes produce several tainted calls in one positive:
    //
    // * the defect followed by an echo of its result (Django `Trunc` then
    //   `JsonResponse`): both separate, and the later one is not a sink;
    // * a wrapper followed by the defect (unzipper `Open.buffer` then
    //   `extract`): only the later one separates, so it is not an echo.
    //
    // Separation is what distinguishes them, so the echo test may only look
    // at siblings that prove it themselves - a candidate that fails
    // separation cannot explain another's taint.
    let mut separating_sinks_by_family: std::collections::BTreeMap<
        String,
        std::collections::BTreeSet<String>,
    > = std::collections::BTreeMap::new();
    for (key, cand, _, fams, _) in &ordered_votes {
        let Candidate::Sink { call, .. } = cand else {
            continue;
        };
        // Same table as the voter trial below (family tables + candidate), so
        // both share one cache entry instead of scanning twice.
        let mut pending: Vec<&PreparedFamily> = Vec::new();
        let mut verdicts: Vec<(String, bool)> = Vec::new();
        for fam in fams {
            let Some(p) = prepared.iter().find(|p| &p.id == fam) else {
                continue;
            };
            match cache.get(&format!("vote|{}|{key}", p.source_hash)) {
                Some((pos, neg)) => verdicts.push((p.id.clone(), pos && !neg)),
                None => pending.push(p),
            }
        }
        // Scans run across cores in family order; the map insert stays serial,
        // so the published order never depends on scheduling.
        let scanned: Vec<(&PreparedFamily, (bool, bool))> = parallel::map_ordered(&pending, |p| {
            let (f_config, f_builtin) = &fam_tables[&p.id];
            let mut trial = f_builtin.clone();
            apply_candidate(&mut trial, cand);
            (*p, p.alert_flags(f_config, &trial))
        });
        for (p, flags) in scanned {
            cache.put(format!("vote|{}|{key}", p.source_hash), flags);
            verdicts.push((p.id.clone(), flags.0 && !flags.1));
        }
        for (fam, separates) in verdicts {
            if separates {
                separating_sinks_by_family
                    .entry(fam)
                    .or_default()
                    .insert(call.clone());
            }
        }
    }
    // Candidates already published in this pass (gate context for
    // regression baselines; see the non-voter regression check below).
    let mut published_cands: Vec<Candidate> = Vec::new();
    // Rejected candidates, kept for the joint pass below: a family can need a
    // sink and a sanitizer together, and neither separates alone.
    let mut rejected: Vec<(String, Candidate, u32, u32, Vec<String>)> = Vec::new();

    let mut candidate_reports: Vec<CandidateReport> = Vec::new();

    for (key, cand, support, fams, voted_cells) in ordered_votes {
        let cell_count = voted_cells.len() as u32;
        // The fact must be validated by at least one voting family that
        // separates under it, and must not break any family that separated
        // at baseline. Trials run under each family's own tables.
        if std::env::var("FXDBG").is_ok() {
            eprintln!("[gate] candidate key={} support={}", key, support);
        }
        // Candidate call names (trigger + guard), a family whose variants
        // never call any of them cannot change separation under this fact,
        // so keep its baseline verdict without re-scanning.
        let cand_calls: Vec<&str> = match &cand {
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
        };

        let mut reject: Option<String> = None;
        // Existential vote: at least one voting family must separate under
        // the fact. The old rule required EVERY voting family to separate
        // (`voted && !sep` -> reject), which let a voter whose own baseline
        // never separates (blind positive, noisy negative) permanently veto
        // the fact its sibling family needs - it can never confirm anything,
        // so it must not be able to block anything either. No voter
        // separating still rejects: an unvalidated fact must not publish.
        let mut any_voter_separates = false;
        let mut first_failing_voter: Option<(String, bool, bool)> = None;
        let pub_fp = trial_cache::hash_str(&format!("{published_cands:?}"));
        for p in &prepared {
            let (f_config, f_builtin) = &fam_tables[&p.id];
            let voted = fams.contains(&p.id);
            let relevant =
                voted || cand_calls.is_empty() || cand_calls.iter().any(|c| p.calls.contains(*c));
            // Voter table: the family's own tables plus the candidate, with
            // no published context. It depends only on (family, candidate),
            // so it is memoised across the pass and across builds.
            let vote_key = format!("vote|{}|{key}", p.source_hash);
            let (vote_pos, vote_neg) = if !relevant {
                (false, false)
            } else if let Some(v) = cache.get(&vote_key) {
                v
            } else {
                let mut trial = f_builtin.clone();
                apply_candidate(&mut trial, &cand);
                let v = p.alert_flags(f_config, &trial);
                cache.put(vote_key, v);
                v
            };
            let sep = if relevant {
                vote_pos && !vote_neg
            } else {
                baseline.get(&p.id).map(|b| b.separates).unwrap_or(false)
            };
            if voted {
                if sep {
                    // A downstream echo separates exactly like the defect whose
                    // result it consumes. Publishing it teaches a sink that
                    // fires on any tainted value of that shape, so the family's
                    // knowledge must ride on the upstream call only.
                    let echoed = match (&cand, separating_sinks_by_family.get(&p.id)) {
                        (Candidate::Sink { call, .. }, Some(siblings)) => {
                            let mut echo_trial = f_builtin.clone();
                            apply_candidate(&mut echo_trial, &cand);
                            p.downstream_echo(f_config, &echo_trial, call, siblings)
                                .map(|upstream| (call.clone(), upstream))
                        }
                        _ => None,
                    };
                    if let Some((call, upstream)) = echoed {
                        reject = Some(format!(
                            "downstream echo: `{call}` only receives a value `{upstream}` already \
                             carries, so it re-names the same defect with a wider blast radius"
                        ));
                        break;
                    }
                    any_voter_separates = true;
                } else if first_failing_voter.is_none() {
                    // Remember which side still fails: "does not separate"
                    // alone cannot be acted on in the learn report. The voter
                    // table was just measured above, so report those flags.
                    first_failing_voter = Some((p.id.clone(), vote_pos, vote_neg));
                }
            }
            if !relevant {
                // The fact cannot change this family at all: its baseline
                // verdict holds by construction.
                continue;
            }
            // Effective baseline: the family's tables plus every fact
            // already published in this pass. The final bundle scans that
            // accumulated context (facts interact: a sibling family's
            // sanitizer silences a noisy negative before a co-occurring
            // policy is even considered), and the gate tier order puts
            // sanitizers first so the context is already learned.
            // Published context only changes when a fact is published, so the
            // base verdict is memoised per (family, published set) instead of
            // being re-measured for every candidate.
            let (base_pos, base_neg) = if published_cands.is_empty() {
                match baseline.get(&p.id) {
                    Some(b) => (b.positive_alerts, b.negative_alerts),
                    None => (false, false),
                }
            } else {
                let base_key = format!("base|{}|{pub_fp}", p.source_hash);
                if let Some(v) = cache.get(&base_key) {
                    v
                } else {
                    let mut base_trial = f_builtin.clone();
                    for pc in &published_cands {
                        apply_candidate(&mut base_trial, pc);
                    }
                    let v = p.alert_flags(f_config, &base_trial);
                    cache.put(base_key, v);
                    v
                }
            };
            // With nothing published yet the trial table IS the voter table.
            let (pos_alerts, neg_alerts) = if published_cands.is_empty() {
                (vote_pos, vote_neg)
            } else {
                let trial_key = format!("pub|{}|{key}|{pub_fp}", p.source_hash);
                if let Some(v) = cache.get(&trial_key) {
                    v
                } else {
                    let mut trial = f_builtin.clone();
                    for pc in &published_cands {
                        apply_candidate(&mut trial, pc);
                    }
                    apply_candidate(&mut trial, &cand);
                    let v = p.alert_flags(f_config, &trial);
                    cache.put(trial_key, v);
                    v
                }
            };
            // Negative-noise regression: applies to every relevant family,
            // voters included — no family may confirm a fact whose cost is
            // its own sibling twin turning noisy. Failed separation stays a
            // non-veto (the existential vote above).
            if !base_neg && neg_alerts {
                reject = Some(format!(
                    "cross-family regression: '{}' negative was clean at baseline but alerts \
                     under this fact (positive_alerts={pos_alerts}, negative_alerts={neg_alerts})",
                    p.id
                ));
                break;
            }
            if !voted && base_pos && !(pos_alerts && !neg_alerts) {
                // Cross-family regression: the fact broke a previously
                // separating family. Reject the fact (shape-thinking creep).
                reject = Some(format!(
                    "cross-family regression: '{}' separated at baseline but not under this \
                     fact (positive_alerts={pos_alerts}, negative_alerts={neg_alerts})",
                    p.id
                ));
                break;
            }
        }
        if reject.is_none() && !any_voter_separates {
            reject = Some(match first_failing_voter {
                Some((id, pos_alerts, neg_alerts)) => format!(
                    "no voting family separates under this fact ('{id}' \
                     positive_alerts={pos_alerts}, negative_alerts={neg_alerts})"
                ),
                None => "no voting family could validate this fact".to_string(),
            });
        }
        // Blast-radius quarantine: a candidate carrying a package may only be
        // published if the voting family actually imports or declares that package.
        if reject.is_none() {
            let cand_pkg = match &cand {
                Candidate::Sink { package, .. } => package.as_deref(),
                Candidate::Sanitizer { package, .. } => package.as_deref(),
                Candidate::Policy { package, .. } => package.as_deref(),
                // Check candidates carrying a family-declared package are
                // published as scoped policies: the blast-radius quarantine
                // must apply to them too.
                Candidate::Check { package, .. } => package.as_deref(),
                _ => None,
            };
            if let Some(pkg) = cand_pkg {
                let pkg_supported = fams.iter().any(|fam_id| {
                    families
                        .iter()
                        .find(|f| &f.id == fam_id)
                        .map_or(false, |f| {
                            f.metadata.package.as_deref() == Some(pkg)
                                || f.metadata.origin.as_deref() == Some(pkg)
                                || {
                                    let is_san = matches!(&cand, Candidate::Sanitizer { .. });
                                    let files = if is_san { &f.negatives } else { &f.positives };
                                    files.iter().any(|(_, src, ext)| {
                                        if let Some(spec) = frensense_lang::spec_for_ext(ext) {
                                            let mut parser = tree_sitter::Parser::new();
                                            if parser
                                                .set_language(&spec.tree_sitter_language())
                                                .is_ok()
                                            {
                                                if let Some(tree) = parser.parse(src, None) {
                                                    // Project-scope: candidate packages are
                                                    // already normalized to the engine's
                                                    // token model (`node:crypto` ->
                                                    // `crypto`), so compare the import's
                                                    // normalized token, not the raw one.
                                                    return spec
                                                        .extract_imports(tree.root_node(), src)
                                                        .iter()
                                                        .any(|i| {
                                                            crate::extract::propose::normalize_pkg(
                                                                &i.package,
                                                            ) == pkg
                                                        });
                                                }
                                            }
                                        }
                                        false
                                    })
                                }
                        })
                });
                if !pkg_supported {
                    reject = Some(format!(
                        "blast-radius quarantine: candidate package '{pkg}' not imported by voting family"
                    ));
                }
            }
        }
        // Sanitizer scope is mandatory: a fact with no class scope cannot be
        // safely applied (the engine would fall back to the legacy
        // cross-class cut), and a bare ubiquitous name is rejected unless the
        // family supplied a package/receiver scope.
        if reject.is_none() {
            if let Candidate::Sanitizer {
                call,
                package,
                classes,
                ..
            } = &cand
            {
                if classes.is_empty() {
                    reject = Some(
                        "sanitizer candidate has no class scope: the family must declare `class:`"
                            .to_string(),
                    );
                } else if package.is_none()
                    && crate::lint::UBIQUITOUS_SANITIZERS
                        .contains(&call.to_ascii_lowercase().as_str())
                {
                    reject = Some(format!(
                        "sanitizer `{call}` is a ubiquitous name with no package/receiver scope"
                    ));
                }
            }
        }
        if let Some(reason) = reject {
            if std::env::var("FXDBG").is_ok() {
                eprintln!("[gate] REJECT key={key} support={support} reason={reason}");
            }
            rejected.push((key.clone(), cand.clone(), support, cell_count, fams.clone()));
            candidate_reports.push(CandidateReport {
                key: key.clone(),
                support,
                cells: cell_count,
                voted_by: fams.clone(),
                verdict: "rejected",
                reason: Some(reason),
            });
            continue;
        }
        if std::env::var("FXDBG").is_ok() {
            eprintln!("[gate] PUBLISH key={key} support={support}");
        }
        candidate_reports.push(CandidateReport {
            key: key.clone(),
            support,
            cells: cell_count,
            voted_by: fams.clone(),
            verdict: "published",
            reason: None,
        });

        publish_fact(
            &cand,
            support,
            cell_count,
            &fams,
            families,
            &mut learned,
            &mut published_cands,
            &mut published,
        );
    }

    // Pass 3: joint trials.
    //
    // A family can need a new sink AND a new sanitizer in the same pair. Judged
    // alone, the sanitizer cannot separate (the positive is silent until the
    // sink exists), and then the sink cannot either (the negative alerts until
    // the sanitizer cuts it). Both are rejected, the family teaches nothing,
    // and neither fact is wrong - only the context was. Trialing the pair is
    // the one shape that can prove either.
    if !rejected.is_empty() {
        let mut jointed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut family_ids: Vec<String> = families.iter().map(|f| f.id.clone()).collect();
        family_ids.sort();
        for fam_id in &family_ids {
            let sinks: Vec<(String, Candidate, u32, u32, Vec<String>)> = rejected
                .iter()
                .filter(|(_, c, _, _, fams)| {
                    fams.contains(fam_id) && matches!(c, Candidate::Sink { .. })
                })
                .cloned()
                .collect();
            let sanitizers: Vec<(String, Candidate, u32, u32, Vec<String>)> = rejected
                .iter()
                .filter(|(_, c, _, _, fams)| {
                    fams.contains(fam_id) && matches!(c, Candidate::Sanitizer { .. })
                })
                .cloned()
                .collect();
            for (sink_key, sink, sink_support, sink_cells, sink_fams) in &sinks {
                for (san_key, san, san_support, san_cells, san_fams) in &sanitizers {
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
                    let mut separated = false;
                    let mut regressed = false;
                    for p in &prepared {
                        let (f_config, f_builtin) = &fam_tables[&p.id];
                        let mut base_trial = f_builtin.clone();
                        for pc in &published_cands {
                            apply_candidate(&mut base_trial, pc);
                        }
                        let (base_pos, base_neg) = p.alert_flags(f_config, &base_trial);
                        let mut trial = base_trial.clone();
                        for c in &pair {
                            apply_candidate(&mut trial, c);
                        }
                        let (pos_alerts, neg_alerts) = p.alert_flags(f_config, &trial);
                        if !base_neg && neg_alerts {
                            regressed = true;
                            break;
                        }
                        if &p.id != fam_id && base_pos && !(pos_alerts && !neg_alerts) {
                            regressed = true;
                            break;
                        }
                        if &p.id == fam_id && pos_alerts && !neg_alerts {
                            separated = true;
                        }
                    }
                    if regressed || !separated {
                        continue;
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
                            families,
                            &mut learned,
                            &mut published_cands,
                            &mut published,
                        );
                    }
                    jointed.insert(sink_key.clone());
                    jointed.insert(san_key.clone());
                    for (key, other) in [(sink_key, san_key), (san_key, sink_key)] {
                        candidate_reports.push(CandidateReport {
                            key: key.clone(),
                            support: if key == sink_key {
                                *sink_support
                            } else {
                                *san_support
                            },
                            cells: if key == sink_key { *sink_cells } else { *san_cells },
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

    emit_learn_report(
        families,
        &prepared,
        &baseline,
        &family_notes,
        &candidate_reports,
        &published,
    );

    published.sort_by(|a, b| {
        let ka = fact_key(&a.entry);
        let kb = fact_key(&b.entry);
        ka.cmp(&kb)
    });
    cache.save();
    (learned, published)
}
