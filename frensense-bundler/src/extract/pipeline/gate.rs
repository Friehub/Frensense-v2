// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::super::learn_report::{emit_learn_report, CandidateReport};
use super::super::{
    apply_candidate, fact_key, joint, publish_fact, scope, Candidate, Family, LearnedFact,
    PreparedFamily,
};
use super::baseline::ReplayBaseline;
use super::proposals::Proposals;
use crate::parallel;
use frensense_engine::analysis::taint::facts::FactTable;
use rustc_hash::FxHashMap;

pub(super) fn run(
    families: &[Family],
    proposals: Proposals,
    replay_baseline: ReplayBaseline,
) -> (FactTable, Vec<LearnedFact>) {
    let Proposals {
        fam_tables,
        mut cache,
        votes,
        family_notes,
    } = proposals;
    let ReplayBaseline {
        prepared,
        family_scope,
        mut effective_flags,
        baseline,
    } = replay_baseline;
    let mut effective_facts: FxHashMap<String, FactTable> = FxHashMap::default();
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
        .map(|(key, entry)| {
            (
                key,
                entry.candidate,
                entry.support,
                entry.families,
                entry.cells,
            )
        })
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
            let Some(index) = family_scope.family_index(fam) else {
                continue;
            };
            let Some(p) = prepared.get(index) else {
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
    let mut published_context = blake3::Hasher::new();
    published_context.update(b"frensense-published-context-v1\0");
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
            crate::output::errln!("[gate] candidate key={} support={}", key, support);
        }
        // Candidate call names (trigger + guard), a family whose variants
        // never call any of them cannot change separation under this fact,
        // so keep its baseline verdict without re-scanning.
        let cand_calls = scope::candidate_calls(&cand);
        let is_idor_cand = matches!(&cand, Candidate::IdorFinderSink { .. });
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
        let pub_fp = published_context.clone().finalize().to_hex().to_string();
        let relevant_indices = family_scope.relevant_indices(&cand_calls, &fams);
        let mut candidate_flags = Vec::with_capacity(relevant_indices.len());
        for family_index in relevant_indices {
            let Some(p) = prepared.get(family_index) else {
                continue;
            };
            let Some((f_config, f_builtin)) = fam_tables.get(&p.id) else {
                continue;
            };
            let voted = fams.contains(&p.id);
            // Effective baseline: the family's tables plus every fact
            // already published in this pass. Fetched before the voter
            // check because the load-bearing rule compares the candidate's
            // separation against what the family already did.
            let Some((base_pos, base_neg)) = effective_flags.get(&p.id).copied() else {
                reject = Some(format!("missing current gate state for family '{}'", p.id));
                break;
            };
            // Voter table: the family's own tables plus the candidate, with
            // no published context. It depends only on (family, candidate),
            // so it is memoised across the pass and across builds.
            let vote_key = format!("vote|{}|{key}", p.source_hash);
            let (vote_pos, vote_neg) = if let Some(v) = cache.get(&vote_key) {
                v
            } else {
                let mut trial = f_builtin.clone();
                apply_candidate(&mut trial, &cand);
                let v = if is_idor_cand {
                    p.idor_alert_flags(f_config, &trial)
                } else {
                    p.alert_flags(f_config, &trial)
                };
                cache.put(vote_key, v);
                v
            };
            let sep = vote_pos && !vote_neg;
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
                    // Fixes 1-3: load-bearing voter, IDOR twin attribution,
                    // and ownership-proof necessity for the negative.
                    let source_delta = super::gate_checks::family_delta_for(families, &p.id);
                    if let Some(reason) = super::gate_checks::absence_gate_rejection(
                        &cand,
                        p,
                        base_pos,
                        base_neg,
                        source_delta,
                        f_config,
                        f_builtin,
                    ) {
                        reject = Some(reason);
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
            // Effective baseline: the family's tables plus every fact
            // already published in this pass. The final bundle scans that
            // accumulated context (facts interact: a sibling family's
            // sanitizer silences a noisy negative before a co-occurring
            // policy is even considered), and the gate tier order puts
            // sanitizers first so the context is already learned.
            // Published context only changes when a fact is published, so the
            // base verdict is memoised per (family, published set) instead of
            // being re-measured for every candidate.
            // With nothing published yet the trial table IS the voter table.
            let (pos_alerts, neg_alerts) = if published_cands.is_empty() {
                (vote_pos, vote_neg)
            } else {
                let trial_key = format!("pub|{}|{key}|{pub_fp}", p.source_hash);
                if let Some(v) = cache.get(&trial_key) {
                    v
                } else {
                    let mut trial = effective_facts.get(&p.id).unwrap_or(f_builtin).clone();
                    apply_candidate(&mut trial, &cand);
                    let v = if is_idor_cand {
                        p.idor_alert_flags(f_config, &trial)
                    } else {
                        p.alert_flags(f_config, &trial)
                    };
                    cache.put(trial_key, v);
                    v
                }
            };
            candidate_flags.push((p.id.clone(), (pos_alerts, neg_alerts)));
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
                crate::output::errln!("[gate] REJECT key={key} support={support} reason={reason}");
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
            crate::output::errln!("[gate] PUBLISH key={key} support={support}");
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
        let encoded_candidate = format!("{cand:?}");
        published_context.update(&(encoded_candidate.len() as u64).to_le_bytes());
        published_context.update(encoded_candidate.as_bytes());
        for (family_id, flags) in candidate_flags {
            let Some((f_config, builtin)) = fam_tables.get(&family_id) else {
                continue;
            };
            let effective = effective_facts
                .entry(family_id.clone())
                .or_insert_with(|| builtin.clone());
            apply_candidate(effective, &cand);
            // IDOR trials score with the checker-only predicate; the
            // accumulated gate context for later candidates keeps the
            // general predicate.
            let flags = if is_idor_cand {
                prepared
                    .iter()
                    .find(|p| p.id == family_id)
                    .map_or(flags, |p| p.alert_flags(f_config, effective))
            } else {
                flags
            };
            effective_flags.insert(family_id, flags);
        }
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
        let mut out = joint::Outputs {
            learned: &mut learned,
            published: &mut published,
            published_cands: &mut published_cands,
            reports: &mut candidate_reports,
        };
        let mut state = joint::ReplayState {
            families,
            prepared: &prepared,
            fam_tables: &fam_tables,
            family_scope: &family_scope,
            effective_facts: &mut effective_facts,
            effective_flags: &mut effective_flags,
        };
        joint::joint_pass(&rejected, &mut state, &mut out);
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
