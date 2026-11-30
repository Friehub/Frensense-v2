// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The joint-trial pass: publishing a sink and a sanitizer a family needs
//! together, neither of which separates the family alone.

use super::learn_report::CandidateReport;
use super::*;

/// Publish the sink/sanitizer pairs that separate together, appending to the
/// learned table, the published list and the per-candidate report.
pub(super) struct Outputs<'a> {
    pub learned: &'a mut FactTable,
    pub published: &'a mut Vec<LearnedFact>,
    pub published_cands: &'a mut Vec<Candidate>,
    pub reports: &'a mut Vec<CandidateReport>,
}

pub(super) fn joint_pass(
    rejected: &[(String, Candidate, u32, u32, Vec<String>)],
    families: &[Family],
    prepared: &[PreparedFamily],
    fam_tables: &FxHashMap<String, (TaintConfig, FactTable)>,
    out: &mut Outputs<'_>,
) {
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
                for p in prepared {
                    let (f_config, f_builtin) = &fam_tables[&p.id];
                    let mut base_trial = f_builtin.clone();
                    for pc in out.published_cands.iter() {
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
