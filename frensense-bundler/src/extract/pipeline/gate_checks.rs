// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Gate clauses that certify an absence (guard) rule.
//!
//! A sink fact is proved by a taint flow the positive has and the negative
//! does not. An IDOR/authorization fact is the opposite shape: the positive
//! alerts because a guard is absent, and the negative stays silent because a
//! guard is present. Separation alone cannot tell that story apart from a
//! passenger vote or a structurally different negative, so the IDOR candidate
//! carries three extra checks:
//!
//! 1. **Load-bearing**: a voter that already separated at baseline confirms
//!    nothing about the candidate - any candidate would pass through it.
//! 2. **Attribution**: the negative must be the positive plus a small binding
//!    (no positive tokens removed), so the twin difference *is* the guard.
//! 3. **Guard necessity**: with the candidate applied and the principal
//!    vocabulary cleared, the negative must alert - its silence came from the
//!    ownership proof, not from an unused record or a structural accident.

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;

use crate::extract::{apply_candidate, shape, Candidate, Family, PreparedFamily};

/// Largest number of tokens a guard binding may add to the positive's shape.
/// Measured: a scoped JS object (`ownerId: req.user.id`) and a Python dict
/// (`"owner_id": request.user.id`) both add 8 tokens; the budget leaves room
/// for a dominating check (`if (record.ownerId !== req.user.id) throw ...`)
/// without admitting a rewritten handler.
const IDOR_ADDED_TOKEN_BUDGET: usize = 32;

/// Shape delta of the family `id`, from its raw twin sources, or
/// `(usize::MAX, usize::MAX)` when the family is not in the list.
pub(super) fn family_delta_for(families: &[Family], id: &str) -> (usize, usize) {
    families
        .iter()
        .find(|f| f.id == id)
        .map(shape::family_delta)
        .unwrap_or((usize::MAX, usize::MAX))
}

/// Fix 1: a voter that already separated at baseline proves nothing about the
/// candidate; it is a passenger riding on a family that the built-in tables
/// already handle.
pub(super) fn load_bearing_rejection(base_pos: bool, base_neg: bool) -> Option<String> {
    if !(base_pos && !base_neg) {
        return None;
    }
    Some(format!(
        "passenger voter: family already separated at baseline \
         (positive_alerts={base_pos}, negative_alerts={base_neg}), so it proves \
         nothing about this fact"
    ))
}

/// Fix 2: the IDOR twin pair must differ only by the guard binding.
pub(super) fn idor_attribution_rejection(source_delta: (usize, usize)) -> Option<String> {
    let (removed, added) = source_delta;
    if removed == 0 && added <= IDOR_ADDED_TOKEN_BUDGET {
        return None;
    }
    Some(format!(
        "non-attributable IDOR twin delta: the negative is not the positive plus a \
         guard binding (tokens_removed={removed}, tokens_added={added}, \
         budget_added={IDOR_ADDED_TOKEN_BUDGET})"
    ))
}

/// Fix 3: clearing the principal vocabulary must make the negative alert,
/// proving the ownership binding is what silenced the rule.
pub(super) fn idor_guard_necessity_rejection(
    p: &PreparedFamily,
    config: &TaintConfig,
    builtin: &FactTable,
    cand: &Candidate,
) -> Option<String> {
    let mut ablated = builtin.clone();
    apply_candidate(&mut ablated, cand);
    ablated.auth_guard_hints.clear();
    if p.negative_alerts_under(config, &ablated) {
        return None;
    }
    Some(
        "guard necessity ablation failed: the IDOR negative stays silent with the \
         principal vocabulary cleared, so its silence is not an ownership proof"
            .to_string(),
    )
}

/// The combined Fix 1/2/3 voter check: a separating voter must be
/// load-bearing, and an IDOR candidate additionally needs an attributable
/// twin delta and a guard whose ablation makes the negative alert.
pub(super) fn absence_gate_rejection(
    cand: &Candidate,
    p: &PreparedFamily,
    base_pos: bool,
    base_neg: bool,
    source_delta: (usize, usize),
    config: &TaintConfig,
    builtin: &FactTable,
) -> Option<String> {
    // Memory contracts teach an abstraction the consumer needs even when the
    // built-in analyzer already separates the training pair (the pair itself
    // is what supplies the contract shape), so they are not passenger votes.
    if !matches!(cand, Candidate::MemoryContract { .. }) {
        if let Some(reason) = load_bearing_rejection(base_pos, base_neg) {
            return Some(reason);
        }
    }
    if !matches!(cand, Candidate::IdorFinderSink { .. }) {
        return None;
    }
    if let Some(reason) = idor_attribution_rejection(source_delta) {
        return Some(reason);
    }
    idor_guard_necessity_rejection(p, config, builtin, cand)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::{Family, FamilyMetadata, PreparedFamily};
    use frensense_engine::analysis::taint::facts::tables_from_exts_with_pack;

    fn ts_tables() -> (TaintConfig, FactTable) {
        tables_from_exts_with_pack(
            ["ts"],
            crate::format::default_pack().learned_facts.as_slice(),
        )
    }

    fn family(pos: &str, neg: &str) -> Family {
        Family {
            id: "idor_unit".to_string(),
            positives: vec![("p.ts".to_string(), pos.to_string(), "ts".to_string())],
            negatives: vec![("n.ts".to_string(), neg.to_string(), "ts".to_string())],
            declared_check_call: None,
            metadata: FamilyMetadata::default(),
        }
    }

    #[test]
    fn load_bearing_rejects_a_baseline_separating_voter() {
        assert!(load_bearing_rejection(true, false).is_some());
        assert!(load_bearing_rejection(false, false).is_none());
        assert!(load_bearing_rejection(false, true).is_none());
    }

    #[test]
    fn attribution_accepts_a_guard_binding_and_rejects_a_rewrite() {
        let _ = ts_tables();
        let guard = family(
            "export function h(req: any, db: any) { return db.findUserRecord({ account: req.params.account }); }\n",
            "export function h(req: any, db: any) { return db.findUserRecord({ account: req.user.account }); }\n",
        );
        let delta = crate::extract::shape::family_delta(&guard);
        assert!(
            idor_attribution_rejection(delta).is_none(),
            "delta={delta:?}"
        );

        let rewritten = family(
            "export function h(req: any, db: any) { return db.findUserRecord({ account: req.params.account }); }\n",
            "export function h(req: any, db: any) { return loadSomethingElse(req.body); }\n",
        );
        let delta = crate::extract::shape::family_delta(&rewritten);
        assert!(
            idor_attribution_rejection(delta).is_some(),
            "delta={delta:?}"
        );
    }

    #[test]
    fn guard_necessity_requires_the_principal_ablation_to_alert() {
        let (config, table) = ts_tables();
        let cand = Candidate::IdorFinderSink {
            call: "db.findUserRecord".to_string(),
            keys: vec!["account".to_string()],
        };
        let guarded = family(
            "export function h(req: any, db: any) { return db.findUserRecord({ account: req.params.account }); }\n",
            "export function h(req: any, db: any) { return db.findUserRecord({ account: req.user.account }); }\n",
        );
        let p = PreparedFamily::new(&guarded, &table).unwrap();
        assert!(idor_guard_necessity_rejection(&p, &config, &table, &cand).is_none());

        let constant = family(
            "export function h(req: any, db: any) { const r = db.findUserRecord({ account: req.params.account }); return r; }\n",
            "export function h(req: any, db: any) { const r = db.findUserRecord({ account: req.params.account }); if (r.ownerId !== \"admin\") return null; return r; }\n",
        );
        let p = PreparedFamily::new(&constant, &table).unwrap();
        assert!(idor_guard_necessity_rejection(&p, &config, &table, &cand).is_some());
    }
}
