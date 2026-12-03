// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
/// What the bare engine makes of one family, and what the replay gate would
/// make of the facts it proposes.
pub(super) struct Verdict {
    pub(super) pos: bool,
    pub(super) neg: bool,
    /// Candidate fact keys the family proposes.
    pub(super) taught: BTreeSet<String>,
    /// Each proposed fact trialled against this family alone:
    /// `(key, positive alerts, negative alerts)`. Left empty when the bare
    /// engine already separates the pair, since a separating pair needs no
    /// fact (an anchor) and a `knowledge`/`precision` family that still
    /// separates is already reported by the purpose checks.
    pub(crate) trials: Vec<(String, bool, bool)>,
}

impl Verdict {
    /// Why the bundle would learn nothing from this family, or `None` when at
    /// least one proposed fact separates its own pair.
    ///
    /// The replay gate publishes a fact only when some voting family
    /// separates under it. A family whose every candidate leaves the twins as
    /// they are contributes neither vocabulary nor evidence, and the failure
    /// is otherwise silent: lint passes, the bundle builds, and the binary
    /// scans both files exactly as before. This names the closest candidate
    /// and the engine verdict that sank it, so the author can act.
    pub(super) fn teachability_gap(&self) -> Option<String> {
        if self.pos && !self.neg {
            return None;
        }
        if self.trials.iter().any(|t| t.1 && !t.2) {
            return None;
        }
        if self.trials.is_empty() {
            return Some(
                "it proposes no fact at all: the twins differ in no source, sink, sanitizer, \
                 guard or check call, so the bundle would scan both exactly as it does today"
                    .to_string(),
            );
        }
        // The closest attempt: a candidate whose fact at least alerts on the
        // positive shows the shape was seen; only the negative did not go
        // quiet. Fall back to the first trial when nothing alerts at all.
        let (key, pos_alerts, neg_alerts) =
            self.trials.iter().find(|t| t.1).unwrap_or(&self.trials[0]);
        let why = match (pos_alerts, neg_alerts) {
            (true, true) => {
                "the positive alerts but so does the negative, so the gate rejects \
                             the fact as a false positive waiting to happen"
            }
            (false, true) => {
                "the positive stays silent while the negative alerts, so the fact \
                              fixes nothing"
            }
            _ => "both sides stay silent, so the fact changes no verdict",
        };
        Some(format!(
            "none of its {} proposed fact(s) separates the pair; closest is `{key}` \
             (positive_alerts={pos_alerts}, negative_alerts={neg_alerts}): {why}",
            self.trials.len()
        ))
    }
}

/// `(stem, language) -> (positive alerts, negative alerts)` under the bare
/// engine tables, exactly as the bundler's replay gate computes its baseline.
pub(super) fn bare_engine_verdicts(corpus: &Path) -> BTreeMap<(String, String), Verdict> {
    use crate::extract::{
        apply_candidate, fact_key, family_tables, group_families, propose, Candidate,
        PreparedFamily,
    };
    let key = |c: &Candidate| {
        let (a, b) = fact_key(&c.to_learned_entry());
        format!("{a}:{b}")
    };
    let mut out = BTreeMap::new();
    let Ok(families) = group_families(corpus) else {
        return out;
    };
    for f in families {
        let (cfg, facts) = family_tables(&f);
        let Ok(p) = PreparedFamily::new(&f, &facts) else {
            continue;
        };
        let (pos, neg) = p.alert_flags(&cfg, &facts);
        // What the bundler would try to teach: the candidate facts the
        // pos/neg delta yields, before the replay gate prunes them.
        let cands = propose(&f, &cfg, &facts);
        let taught: BTreeSet<String> = cands.iter().map(key).collect();
        // What each of those would actually do: trial it against this family
        // on its own, the way the gate's per-family vote does, so a family
        // that cannot teach anything says so before the bundle is built.
        let trials: Vec<(String, bool, bool)> = if pos && !neg {
            Vec::new()
        } else {
            cands
                .iter()
                .map(|c| {
                    let mut trial = facts.clone();
                    apply_candidate(&mut trial, c);
                    let (pa, na) = p.alert_flags(&cfg, &trial);
                    (key(c), pa, na)
                })
                .collect()
        };
        let flags = Verdict {
            pos,
            neg,
            taught,
            trials,
        };
        // Family ids are the stem, or `stem (language)` after a collision.
        let (stem, lang) = match f.id.split_once(" (") {
            Some((s, l)) => (s.to_string(), l.trim_end_matches(')').to_string()),
            None => (f.id.clone(), f.language().unwrap_or("").to_string()),
        };
        out.insert((stem, lang), flags);
    }
    out
}
