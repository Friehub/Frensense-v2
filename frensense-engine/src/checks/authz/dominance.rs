// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `mod.rs` to keep that module readable.

use super::*;

/// Is the instruction a pure copy of one of `aliases`?
pub(super) fn is_copy_of(ins: &Instruction, aliases: &FxHashSet<VarId>) -> bool {
    if let Instruction::AddressOf { src, .. } = ins {
        return aliases.contains(src);
    }
    matches!(
        ins,
        Instruction::Assign {
            src: Operand::Var(v),
            ..
        } | Instruction::Cast {
            src: Operand::Var(v),
            ..
        } | Instruction::UnaryOp {
            src: Operand::Var(v),
            ..
        } if aliases.contains(v)
    )
}
/// `base` is `root`, or a value derived from it through assignments.
pub(super) fn basis_contains(ir: &FunctionIR, base: VarId, root: VarId) -> bool {
    if base == root {
        return true;
    }
    let mut cur = base;
    for _ in 0..MAX_HOPS {
        let mut next = None;
        'outer: for block in ir.blocks.values() {
            for ins in &block.instructions {
                if let Instruction::Assign {
                    dest,
                    src: Operand::Var(v),
                } = ins
                    && *dest == cur
                {
                    if *v == root {
                        return true;
                    }
                    next = Some(*v);
                    break 'outer;
                }
            }
        }
        match next {
            Some(v) => cur = v,
            None => return false,
        }
    }
    false
}
/// Does the instruction read `var` as an input?
pub(super) fn instruction_reads(ins: &Instruction, var: VarId) -> bool {
    let reads = |op: &Operand| matches!(op, Operand::Var(v) if *v == var);
    match ins {
        Instruction::AddressOf { src, .. } => *src == var,
        Instruction::Assign { src, .. }
        | Instruction::Cast { src, .. }
        | Instruction::UnaryOp { src, .. } => reads(src),
        Instruction::BinaryOp { lhs, rhs, .. } => reads(lhs) || reads(rhs),
        Instruction::LoadField { base, .. } => *base == var,
        Instruction::LoadElement { base, index, .. } => *base == var || reads(index),
        Instruction::StoreField { base, src, .. } => *base == var || reads(src),
        Instruction::StoreElement {
            base, index, src, ..
        } => *base == var || reads(index) || reads(src),
        Instruction::CallStatic { args, .. } => args.iter().any(reads),
        Instruction::CallVirtual { receiver, args, .. } => {
            reads(receiver) || args.iter().any(reads)
        }
        Instruction::CallPointer { func_ptr, args, .. } => {
            reads(func_ptr) || args.iter().any(reads)
        }
        Instruction::Await { promise, .. } => reads(promise),
        _ => false,
    }
}
/// Dominator sets per block (iterative, over the block graph).
pub(super) fn dominators(ir: &FunctionIR) -> FxHashMap<BlockId, FxHashSet<BlockId>> {
    let all: FxHashSet<BlockId> = ir.blocks.keys().copied().collect();
    let entry = ir.entry_block;
    let mut dom: FxHashMap<BlockId, FxHashSet<BlockId>> = ir
        .blocks
        .keys()
        .map(|b| {
            if *b == entry {
                let mut s = FxHashSet::default();
                s.insert(entry);
                (*b, s)
            } else {
                (*b, all.clone())
            }
        })
        .collect();
    loop {
        let mut changed = false;
        for (bid, block) in &ir.blocks {
            if *bid == entry {
                continue;
            }
            let mut new: Option<FxHashSet<BlockId>> = None;
            for pred in &block.predecessors {
                let Some(pdom) = dom.get(pred) else { continue };
                new = Some(match new {
                    None => pdom.clone(),
                    Some(acc) => acc.intersection(pdom).copied().collect(),
                });
            }
            let mut new = new.unwrap_or_default();
            new.insert(*bid);
            if dom.get(bid) != Some(&new) {
                dom.insert(*bid, new);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    dom
}
/// Can `from` reach `to` by following successors?
pub(super) fn can_reach(ir: &FunctionIR, from: BlockId, to: BlockId) -> bool {
    if from == to {
        return true;
    }
    let mut seen: FxHashSet<BlockId> = FxHashSet::default();
    let mut queue = vec![from];
    seen.insert(from);
    while let Some(b) = queue.pop() {
        let Some(block) = ir.blocks.get(&b) else {
            continue;
        };
        for next in &block.successors {
            if *next == to {
                return true;
            }
            if seen.insert(*next) {
                queue.push(*next);
            }
        }
    }
    false
}
