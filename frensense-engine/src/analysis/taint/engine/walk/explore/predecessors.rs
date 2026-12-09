// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Methods split out of `explore.rs` to keep that module readable.

use super::*;

impl<'a> BackwardTaintEngine<'a> {
    /// The predecessors of the step's node: local value-flow edges (phi arms
    /// pruned by branch feasibility) and cross-function edges (a formal
    /// parameter's actual arguments, a call destination's callee returns),
    /// restricted to the entry call site when the k=1 context names one.
    pub(super) fn gather_predecessors(&self, step: &WalkStep<'_>) -> Preds {
        let WalkStep {
            cf,
            ir,
            key,
            ctx,
            is_formal_param,
            ..
        } = *step;

        // Local predecessors (optionally honouring suppression).
        let mut local_preds: Vec<NodeKey> = if self.honour_suppression {
            self.prog.local_predecessors(cf, &key)
        } else {
            match self.prog.functions[cf].svfg.node(&key) {
                Some(n) => n.predecessors(),
                None => Vec::new(),
            }
        };

        // Branch feasibility at phis: a Phi merges values from sibling arms;
        // when the branch condition is a constant comparison, the infeasible
        // arm never executes and its definition must not feed the merge
        // (`bar = const if 7*18+106 > 200 else param` - the tainted else arm is
        // dead). Filter phi predecessors here rather than in the SVFG:
        // feasibility is a walk-time question and the graph stays a pure
        // value-flow structure.
        let is_phi = self.prog.functions[cf]
            .svfg
            .node(&key)
            .is_some_and(|n| n.kind == NodeKind::Phi);
        if is_phi {
            let infeasible = phi_infeasible_incoming(ir, key.block, key.var);
            if !infeasible.is_empty() {
                local_preds.retain(|pk| {
                    // Post-SSA each incoming var is defined in its arm block;
                    // the def node key carries that block.
                    !infeasible
                        .iter()
                        .any(|(blk, var)| *blk == pk.block && *var == pk.var)
                });
            }
        }

        // A read of framework plumbing does not carry the caller's data back
        // into the request object it was read from.
        if let Some(base) = self.benign_member_base(ir, &key) {
            local_preds.retain(|pk| pk.var != base);
        }

        // Cross predecessors (reverse index): who feeds this node from another
        // function? For a FormalParam that means actual-args at caller call
        // sites; for an ActualRet that means the callee's FormalRet nodes.
        let mut cross_preds: Vec<(usize, NodeKey)> = self
            .reverse_cross
            .get(&(cf, key))
            .cloned()
            .unwrap_or_default();

        // k=1 call-site context (phase 5): a formal parameter's value arrived
        // through ONE invocation - the call site the walk entered this function
        // by. Only that site's actual arguments explain it; sibling callers'
        // args are a different invocation entirely. Empty context (root
        // function, heap-edge entry, cap collapse): no filter - the sound k=0
        // over-approximation.
        if is_formal_param && let Some((f_expect, site_expect)) = self.ctx_last(ctx) {
            cross_preds.retain(|(pf, pk)| {
                *pf == f_expect
                    && matches!(
                        self.prog.functions[*pf].svfg.node(pk).map(|n| &n.kind),
                        Some(NodeKind::ActualArg { call_site, .. })
                            if *call_site == site_expect
                    )
            });
        }

        (local_preds, cross_preds)
    }
}
