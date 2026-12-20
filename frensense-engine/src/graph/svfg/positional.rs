// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Positional resolution of literal element reads on a locally built list.
//!
//! A container whose whole shape is visible - created empty, mutated only by
//! `append`/`pop`/`lst[<literal>] = x` in one non-repeating block - can answer
//! a literal-index read by POSITION. Every other container keeps the wildcard
//! field, which is the conservative direction. The pass also carries the
//! receiver-mutating method list the heap pass uses to recognise stores.

use crate::ir::function::*;
use rustc_hash::{FxHashMap, FxHashSet};

use super::SvfgBuilder;

pub(super) fn mutates_receiver_object(method: &str) -> bool {
    matches!(
        method,
        "append" | "push" | "add" | "extend" | "unshift" | "insert" | "set" | "write"
    )
}

/// Positional element accesses of the containers
/// [`SvfgBuilder::positional_lists`] could model.
#[derive(Debug, Default)]
pub(super) struct PositionalLists {
    /// `(block, instruction)` of a store the shape model owns, so the generic
    /// wildcard store collection skips it.
    pub(super) writes: FxHashSet<(BlockId, usize)>,
    /// `(block, instruction)` of a literal-index read -> the store that holds
    /// that index there (`None` = the slot is empty, so the read is clean).
    /// Absent means the read is not positional.
    pub(super) reads: FxHashMap<(BlockId, usize), Option<(BlockId, usize, VarId)>>,
}

/// Methods that change a container's element layout.
fn changes_list_shape(method: &str) -> bool {
    matches!(
        method,
        "append" | "push" | "insert" | "extend" | "remove" | "pop" | "clear" | "sort" | "reverse"
    )
}

impl<'a> SvfgBuilder<'a> {
    /// Resolve literal element reads of a locally built list by POSITION.
    ///
    /// `lst = []; lst.append('safe'); lst.append(t); lst.append('more');
    /// lst.pop(0); bar = lst[1]` reads `'more'`. The generic model records every
    /// `append` argument under the wildcard field, so a read at one index
    /// matches the tainted element stored at another and a clean read is
    /// reported.
    ///
    /// A position is claimed only where the shape is provable: every reference
    /// to the container sits in ONE block, that block cannot run twice, the
    /// container is freshly allocated inside it, and every mutation is
    /// positional (`append(x)`, `pop(<literal>)`, `container[<literal>] = x`).
    /// A loop, an escape to a call, an `insert`/`extend`/`remove`, or a
    /// variable index leaves the container on the wildcard path, which is the
    /// conservative direction.
    pub(super) fn positional_lists(&self, block_ids: &[BlockId]) -> PositionalLists {
        let mut out = PositionalLists::default();
        for (base, block_id) in self.list_shape_candidates(block_ids) {
            let Some(block) = self.ir.blocks.get(&block_id) else {
                continue;
            };
            let Some((writes, reads)) = Self::positional_slots(block_id, base, block) else {
                continue;
            };
            out.writes.extend(writes);
            out.reads.extend(reads);
        }
        out
    }

    /// Containers whose whole shape is visible, with the one block that holds
    /// every reference to them.
    fn list_shape_candidates(&self, block_ids: &[BlockId]) -> Vec<(VarId, BlockId)> {
        // Where each variable is mentioned, and which mutation instructions
        // touch it in a form the shape model does not handle.
        let mut blocks_of: FxHashMap<VarId, FxHashSet<BlockId>> = FxHashMap::default();
        let mut mutations: FxHashMap<VarId, Vec<(BlockId, usize)>> = FxHashMap::default();
        let mut unmodelled: FxHashSet<VarId> = FxHashSet::default();

        for &block_id in block_ids {
            let Some(block) = self.ir.blocks.get(&block_id) else {
                continue;
            };
            for (idx, instr) in block.instructions.iter().enumerate() {
                for var in super::uses::instruction_uses(instr)
                    .into_iter()
                    .chain(instr.defs())
                {
                    blocks_of.entry(var).or_default().insert(block_id);
                }
                let Instruction::CallVirtual {
                    receiver: Operand::Var(r),
                    method,
                    ..
                } = instr
                else {
                    continue;
                };
                if !changes_list_shape(method) {
                    continue;
                }
                mutations.entry(*r).or_default().push((block_id, idx));
                if !matches!(method.as_str(), "append" | "pop") {
                    unmodelled.insert(*r);
                }
            }
            for var in Self::terminator_uses(&block.terminator) {
                blocks_of.entry(var).or_default().insert(block_id);
            }
        }

        let mut candidates = Vec::new();
        for (base, sites) in mutations {
            if unmodelled.contains(&base) {
                continue;
            }
            let Some(blocks) = blocks_of.get(&base) else {
                continue;
            };
            // One block means the shape is a straight line: no other block can
            // append to or read the container.
            if blocks.len() != 1 {
                continue;
            }
            let Some(&(block_id, _)) = sites.first() else {
                continue;
            };
            if !blocks.contains(&block_id) || self.runs_more_than_once(block_id) {
                continue;
            }
            let created_here = match self.allocation_def(base) {
                Some(key) => key.block == block_id,
                None => self.fresh_container_def(base, block_id),
            };
            if created_here {
                candidates.push((base, block_id));
            }
        }
        candidates
    }

    /// Positional slot resolution for one container inside one block.
    ///
    /// `None` means the block mutates the container in a shape the model does
    /// not own (a shifted slot it cannot follow), so the container stays on
    /// the wildcard path.
    #[allow(
        clippy::type_complexity,
        reason = "the write sites and read answers travel together; a named struct would only move the tuple"
    )]
    fn positional_slots(
        block_id: BlockId,
        base: VarId,
        block: &BasicBlock,
    ) -> Option<(
        Vec<(BlockId, usize)>,
        Vec<((BlockId, usize), Option<(BlockId, usize, VarId)>)>,
    )> {
        // Index -> the store instruction that currently holds it. A `pop`
        // shifts the entries above it down, so the store answering a read
        // is resolved at the read's own point in the block, not at the
        // store's.
        let mut slots: Vec<Option<(BlockId, usize, VarId)>> = Vec::new();
        let mut writes: Vec<(BlockId, usize)> = Vec::new();
        let mut reads: Vec<((BlockId, usize), Option<(BlockId, usize, VarId)>)> = Vec::new();
        for (idx, instr) in block.instructions.iter().enumerate() {
            match instr {
                Instruction::CallVirtual {
                    receiver: Operand::Var(r),
                    method,
                    args,
                    ..
                } if *r == base => match method.as_str() {
                    "append" if args.len() == 1 => {
                        slots.push(match args.first() {
                            Some(Operand::Var(v)) => Some((block_id, idx, *v)),
                            _ => None,
                        });
                        writes.push((block_id, idx));
                    }
                    "pop" => match args.first() {
                        Some(Operand::IntLiteral(k)) if *k >= 0 && (*k as usize) < slots.len() => {
                            slots.remove(*k as usize);
                        }
                        _ => return None,
                    },
                    _ => {}
                },
                Instruction::StoreElement {
                    base: b,
                    index: Operand::IntLiteral(k),
                    src,
                    ..
                } if *b == base => {
                    if *k < 0 {
                        return None;
                    }
                    let k = *k as usize;
                    if slots.len() <= k {
                        slots.resize(k + 1, None);
                    }
                    slots[k] = match src {
                        Operand::Var(v) => Some((block_id, idx, *v)),
                        _ => None,
                    };
                    writes.push((block_id, idx));
                }
                Instruction::LoadField { base: b, field, .. } if *b == base => {
                    if let Ok(k) = field.parse::<usize>() {
                        reads.push(((block_id, idx), slots.get(k).copied().flatten()));
                    }
                }
                Instruction::LoadElement {
                    base: b,
                    index: Operand::IntLiteral(k),
                    ..
                } if *b == base && *k >= 0 => {
                    reads.push(((block_id, idx), slots.get(*k as usize).copied().flatten()));
                }
                _ => {}
            }
        }
        Some((writes, reads))
    }

    /// Is `var` a container this function creates from an empty literal?
    ///
    /// `lst = []` lowers to a copy of the lowering's unknown operand (the
    /// literal itself has no allocation), so its def is an `Assign` from
    /// `Operand::Unknown` inside the shape block. A formal parameter has no
    /// local def at all, and a copy of another value copies a `Var`, so
    /// neither can be mistaken for a container created here.
    fn fresh_container_def(&self, var: VarId, block: BlockId) -> bool {
        let Some(key) = self.def_site.get(&var) else {
            return false;
        };
        key.block == block && self.is_fresh_empty_literal(var)
    }

    /// Is `var` the lowering of an empty container literal?
    ///
    /// `lst = []` produces no allocation (an empty literal lowers to the
    /// unknown operand), so its emptiness is the evidence that a read of it
    /// holds nothing but what later stores put there.
    pub(super) fn is_fresh_empty_literal(&self, var: VarId) -> bool {
        let Some(key) = self.def_site.get(&var) else {
            return false;
        };
        matches!(
            key.instruction(self.ir),
            Some(Instruction::Assign {
                src: Operand::Unknown,
                ..
            })
        )
    }

    /// Can this block be entered more than once in one call? A loop body's
    /// shape is not a straight line: positions computed from a single pass are
    /// wrong when the block repeats, so the position model is not claimed.
    fn runs_more_than_once(&self, block: BlockId) -> bool {
        let Some(data) = self.ir.blocks.get(&block) else {
            return true;
        };
        let mut stack: Vec<BlockId> = data.successors.clone();
        let mut seen = FxHashSet::default();
        while let Some(next) = stack.pop() {
            if next == block {
                return true;
            }
            if !seen.insert(next) {
                continue;
            }
            if let Some(d) = self.ir.blocks.get(&next) {
                stack.extend(d.successors.iter().copied());
            }
        }
        false
    }

    /// The variables a terminator reads.
    fn terminator_uses(term: &Terminator) -> Vec<VarId> {
        let mut v = Vec::new();
        let push_op = |op: &Operand, v: &mut Vec<VarId>| {
            if let Operand::Var(var) = op {
                v.push(*var);
            }
        };
        match term {
            Terminator::Return { src: Some(src) } => push_op(src, &mut v),
            Terminator::Throw { src } => push_op(src, &mut v),
            Terminator::Branch { cond, .. } => push_op(cond, &mut v),
            Terminator::Switch { cond, cases, .. } => {
                push_op(cond, &mut v);
                for (case_op, _) in cases {
                    push_op(case_op, &mut v);
                }
            }
            _ => {}
        }
        v
    }
}
