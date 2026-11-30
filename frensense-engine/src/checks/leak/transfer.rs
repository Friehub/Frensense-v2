// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Per-instruction transfer and edge joins for the leak state.

use crate::checks::memory_summary::MemorySummaryRegistry;
use crate::ir::function::{
    BasicBlock, BlockId, FunctionIR, Instruction, Operand, Terminator, VarId,
};
use rustc_hash::{FxHashMap, FxHashSet};

use super::lattice::*;

/// Apply one block's instructions to the state: releases kill,
/// ownership escapes remove, SSA copies rebind, fresh allocations gen.
pub(super) fn transfer(
    summaries: &MemorySummaryRegistry,
    allocs: &FxHashMap<VarId, Alloc>,
    parents: &FxHashMap<VarId, Vec<VarId>>,
    params: &FxHashSet<VarId>,
    block: &BasicBlock,
    state: &mut PointsTo,
) {
    for instr in &block.instructions {
        match instr {
            Instruction::CallStatic {
                dest, func, args, ..
            } => {
                call_transfer(
                    summaries,
                    allocs,
                    parents,
                    params,
                    state,
                    Some(func.as_str()),
                    args,
                    *dest,
                    &[],
                );
            }
            Instruction::CallVirtual {
                dest,
                method,
                receiver,
                args,
                ..
            } => {
                call_transfer(
                    summaries,
                    allocs,
                    parents,
                    params,
                    state,
                    Some(method.as_str()),
                    args,
                    *dest,
                    std::slice::from_ref(receiver),
                );
            }
            Instruction::CallPointer { dest, args, .. } => {
                call_transfer(
                    summaries,
                    allocs,
                    parents,
                    params,
                    state,
                    None,
                    args,
                    *dest,
                    &[],
                );
            }
            Instruction::StoreField { src, .. }
            | Instruction::StoreElement { src, .. }
            | Instruction::StoreGlobal { src, .. } => {
                let (ids, _) = resolve(src, state, parents);
                for id in ids {
                    drop_alloc(state, id);
                }
            }
            Instruction::Assign { dest, src } | Instruction::Cast { dest, src, .. } => {
                let held = match src {
                    Operand::Var(s) => state.get(s).cloned(),
                    _ => None,
                };
                match held {
                    // Ownership reassigned to a parameter leaves the frame.
                    Some(set) if params.contains(dest) => {
                        for id in set {
                            drop_alloc(state, id);
                        }
                    }
                    Some(set) => {
                        state.insert(*dest, set);
                    }
                    None => {
                        state.remove(dest);
                    }
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn call_transfer(
    summaries: &MemorySummaryRegistry,
    allocs: &FxHashMap<VarId, Alloc>,
    parents: &FxHashMap<VarId, Vec<VarId>>,
    params: &FxHashSet<VarId>,
    state: &mut PointsTo,
    func: Option<&str>,
    args: &[Operand],
    dest: Option<VarId>,
    extra: &[Operand],
) {
    // Consumed arguments are released / ownership-transferred by contract.
    let consumes: Vec<usize> = func
        .and_then(|f| {
            let c = summaries.consumes_params(f);
            if c.is_empty() { None } else { Some(c) }
        })
        .unwrap_or_default();
    for (i, arg) in args.iter().enumerate() {
        if !consumes.contains(&i) {
            continue;
        }
        let (ids, _) = resolve(arg, state, parents);
        for id in ids {
            drop_alloc(state, id);
        }
    }
    // Derived handles passed to an unknown callee hand off the object;
    // direct pointers keep frame ownership unless an explicit contract
    // consumes the argument (handled in the first loop above).
    for arg in args.iter().chain(extra.iter()) {
        let (ids, direct) = resolve(arg, state, parents);
        if direct {
            continue;
        }
        for id in ids {
            drop_alloc(state, id);
        }
    }
    // Fresh result joins the frame's live set - unless the call writes it
    // straight into a parameter, which belongs to the caller's frame.
    if let Some(d) = dest
        && allocs.contains_key(&d)
        && !params.contains(&d)
    {
        let mut held = FxHashSet::default();
        held.insert(d);
        state.insert(d, held);
    }
}

/// State at `bid`'s entry: union over predecessor exits, each with its
/// own edge applied - a null-guard edge drops the allocation before the
/// join (the failed-allocation path carries no live object), and phi
/// nodes take the predecessor's value for their argument. Predecessors
/// behind a statically dead edge contribute nothing.
pub(super) fn join_edges(
    ir: &FunctionIR,
    defs: &FxHashMap<VarId, &Instruction>,
    parents: &FxHashMap<VarId, Vec<VarId>>,
    storage: &FxHashMap<VarId, VarId>,
    out_state: &FxHashMap<BlockId, PointsTo>,
    bid: BlockId,
    facts: &crate::analysis::taint::facts::FactTable,
) -> PointsTo {
    let mut live: PointsTo = PointsTo::default();
    if bid == ir.entry_block {
        return live;
    }
    let Some(block) = ir.blocks.get(&bid) else {
        return live;
    };
    for pred in &block.predecessors {
        let Some(pred_block) = ir.blocks.get(pred) else {
            continue;
        };
        if dead_edge(pred_block, bid) {
            continue;
        }
        let Some(mut p) = out_state.get(pred).cloned() else {
            continue;
        };
        edge_guard_kill(ir, defs, parents, storage, *pred, bid, &mut p, facts);
        // Phi nodes merge per-edge: this predecessor contributes its own
        // value for the phi argument.
        for phi in &block.phis {
            if let Some((_, arg)) = phi.incoming.iter().find(|(b, _)| b == pred)
                && let Some(set) = p.get(arg)
            {
                let carried: Vec<VarId> = set.iter().copied().collect();
                p.entry(phi.dest).or_default().extend(carried);
            }
        }
        for (v, set) in p {
            live.entry(v).or_default().extend(set);
        }
    }
    live
}

/// On edge `pred -> succ`, a guard condition proves facts that make the
/// live state inconsistent with the edge: `== NULL`/`!= NULL`/`!p` says
/// the storage is NULL on the null edge (a failed allocation, not a
/// live object) - every version of it, so stale bindings a loop join
/// carried along go too - and pointer identity (`p != buf` taken false,
/// `p == buf` taken true) says both variables denote the same object -
/// so an allocation bound to one but absent from the other cannot be
/// live here (`buf` itself, a stack buffer or another pointer, never
/// holds it).
#[allow(clippy::too_many_arguments)] // guard plumbing, no meaningful grouping
pub(super) fn edge_guard_kill(
    ir: &FunctionIR,
    defs: &FxHashMap<VarId, &Instruction>,
    parents: &FxHashMap<VarId, Vec<VarId>>,
    storage: &FxHashMap<VarId, VarId>,
    pred: BlockId,
    succ: BlockId,
    state: &mut PointsTo,
    facts: &crate::analysis::taint::facts::FactTable,
) {
    let Some(block) = ir.blocks.get(&pred) else {
        return;
    };
    let Terminator::Branch {
        cond,
        true_block,
        false_block,
    } = &block.terminator
    else {
        return;
    };
    let on_true = *true_block == succ;
    let on_false = *false_block == succ;
    let Operand::Var(c) = cond else {
        return;
    };
    // The C lowering renders the NULL macro as either a Null operand or
    // a string literal; which literals compare as the null pointer is
    // spec-owned vocabulary (`FactTable::null_tokens`).
    let is_nullish = |o: &Operand| match o {
        Operand::Null | Operand::IntLiteral(0) => true,
        Operand::StringLiteral(s) => facts.is_null_token(s),
        _ => false,
    };
    let compared = match defs.get(c) {
        Some(Instruction::BinaryOp { op, lhs, rhs, .. }) => {
            let eq = matches!(op.as_str(), "==" | "===");
            let ne = matches!(op.as_str(), "!=" | "!==");
            if (eq && on_true) || (ne && on_false) {
                match (lhs, rhs) {
                    (Operand::Var(v), r) if is_nullish(r) => Some(*v),
                    (l, Operand::Var(v)) if is_nullish(l) => Some(*v),
                    (Operand::Var(a), Operand::Var(b)) => {
                        identity_kill(state, *a, *b);
                        None
                    }
                    _ => None,
                }
            } else {
                None
            }
        }
        Some(Instruction::UnaryOp {
            op,
            src: Operand::Var(v),
            ..
        }) if (op == "!" || op == "not") && on_true => Some(*v),
        // Truthiness test, `if (p)` / `while (p)`: the false edge is the
        // NULL edge. Without it `if (types) free(types);` kept the
        // allocation live down the "types is NULL" side.
        Some(Instruction::UnaryOp { .. }) => None,
        _ if on_false => Some(*c),
        _ => None,
    };
    if let Some(v) = compared {
        let (ids, _) = resolve(&Operand::Var(v), state, parents);
        for id in ids {
            drop_alloc(state, id);
        }
        // The proof is about the storage, not one binding: where `v` is
        // NULL, no version of the same storage can hold a live object.
        for id in storage_held(state, storage, v) {
            drop_alloc(state, id);
        }
    }
}
