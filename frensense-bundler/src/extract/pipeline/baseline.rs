// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::super::learn_report::Baseline;
use super::super::scope::{self, FamilyScopeIndex};
use super::super::trial_cache::TrialCache;
use super::super::{Family, PreparedFamily};
use crate::parallel;
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;
use rustc_hash::FxHashMap;

pub(super) struct ReplayBaseline {
    pub(super) prepared: Vec<PreparedFamily>,
    pub(super) family_scope: FamilyScopeIndex,
    pub(super) effective_flags: FxHashMap<String, (bool, bool)>,
    pub(super) baseline: FxHashMap<String, Baseline>,
}

pub(super) fn prepare(
    families: &[Family],
    fam_tables: &FxHashMap<String, (TaintConfig, FactTable)>,
    cache: &mut TrialCache,
) -> ReplayBaseline {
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
            crate::output::errln!("[facts] skip family {}: no seeded tables", f.id);
            return None;
        };
        match PreparedFamily::new(f, facts) {
            Ok(p) => Some(p),
            Err(e) => {
                crate::output::errln!("[facts] skip family {}: {e}", f.id);
                None
            }
        }
    })
    .into_iter()
    .flatten()
    .collect();
    let family_scope = scope::FamilyScopeIndex::from_prepared(&prepared);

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
    let effective_flags = scope::initial_effective_flags(&prepared, &baseline_flags);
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
                crate::output::errln!("[facts] {} baseline {b:?}", p.id);
            }
        }
    }

    ReplayBaseline {
        prepared,
        family_scope,
        effective_flags,
        baseline,
    }
}
