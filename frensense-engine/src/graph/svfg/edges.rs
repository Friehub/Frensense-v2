// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Pass 3: field-sensitive heap edges (`store.src -> load.dest`).
//!
//! Split out of `svfg.rs` so the builder keeps the passes it owns visible and
//! the store/load matching lives beside the helpers it consults.

use crate::ir::function::*;

use super::positional::{PositionalLists, mutates_receiver_object};
use super::{EdgeClass, NodeKey, SvfgBuilder, keyed::keyed_load_field, keyed::keyed_store_field};

impl<'a> SvfgBuilder<'a> {
    /// Pass 3: field-sensitive heap edges.
    ///
    /// `StoreField { base, field, src }` writes a value into an object field;
    /// `LoadField { base, field, dest }` reads it back. The generic Pass 2
    /// edges only connect `src → store` and `base → load`, so taint written
    /// into `obj.data` dies in the opaque memory state and a later
    /// `x = obj.data` reads clean, the classic missed-bug shape
    /// `obj.data = source(); sink(obj.data)`.
    ///
    /// This pass links them explicitly:
    ///
    /// ```text
    ///   def(src) ──▶ use(store.src) ──▶ def(load.dest)
    /// ```
    ///
    /// whenever the store's and load's *bases* may denote the same object
    /// (checked with the points-to analysis: intersecting base location
    /// sets, or both sides resolving to the same named parameter) and the
    /// field names match. `StoreElement`/`LoadElement` participate through
    /// the same mechanism with the wildcard field `"*"`.
    ///
    /// The pass runs on the SSA form, so a strong store kills the flow from
    /// earlier same-field stores only implicitly: the load simply also links
    /// to the later store, and both edges exist (over-approximation, never
    /// under-approximation, sound for taint).
    pub(super) fn connect_heap_edges(&mut self, block_ids: &[BlockId]) {
        // Containers whose whole shape is visible: their stores and literal
        // index reads are resolved by position instead of by the wildcard
        // match every other container uses.
        let positional = self.positional_lists(block_ids);
        let stores = self.collect_heap_stores(block_ids, &positional);
        if stores.is_empty() && positional.reads.is_empty() {
            return;
        }

        // For every field load, link to every matching store.
        for &block_id in block_ids {
            let block = &self.ir.blocks[&block_id];
            for (idx, instr) in block.instructions.iter().enumerate() {
                // A positional read resolves to the one store holding its index
                // at this point in the block (or to nothing, when the slot is
                // empty) - never to every value the container ever held.
                if let Some(answer) = positional.reads.get(&(block_id, idx)) {
                    if let Some((store_block, store_idx, src_var)) = *answer
                        && let Some((_, _, dest_key)) = Self::heap_load_site(block_id, idx, instr)
                    {
                        self.graph.add_typed_edge(
                            NodeKey::instr(store_block, store_idx, src_var),
                            dest_key,
                            EdgeClass::Heap,
                        );
                    }
                    continue;
                }
                let Some((base, field, load_dest_key)) = Self::heap_load_site(block_id, idx, instr)
                else {
                    continue;
                };
                for (sbase, sfield, src_use_key) in &stores {
                    if sfield != &field && field != "*" && sfield != "*" {
                        continue; // field-sensitive: exact match or a wildcard side
                    }
                    if !self.may_alias_cached(*sbase, base) {
                        continue;
                    }
                    self.graph
                        .add_typed_edge(*src_use_key, load_dest_key, EdgeClass::Heap);
                }
            }
        }
    }

    /// Every field store in the region, as `(base, field, src_use_key)`.
    ///
    /// A write the positional model owns is skipped here: keeping its wildcard
    /// entry would let a read at another index match it again. A receiver
    /// mutation records its value under the literal key when it has one
    /// (`conf.set('s', 'k', v)`, `m.set('k', v)`), so a read of another key
    /// cannot match it; without literal keys the store stays wildcard, which
    /// never under-approximates a variable-key caller.
    fn collect_heap_stores(
        &self,
        block_ids: &[BlockId],
        positional: &PositionalLists,
    ) -> Vec<(VarId, String, NodeKey)> {
        let mut stores: Vec<(VarId, String, NodeKey)> = Vec::new();
        for &block_id in block_ids {
            let block = &self.ir.blocks[&block_id];
            for (idx, instr) in block.instructions.iter().enumerate() {
                if positional.writes.contains(&(block_id, idx)) {
                    continue;
                }
                let (base, field, src) = match instr {
                    Instruction::StoreField {
                        base, field, src, ..
                    } => (*base, field.clone(), src),
                    Instruction::StoreElement {
                        base, index, src, ..
                    } => (
                        *base,
                        match index {
                            Operand::StringLiteral(s) => s.clone(),
                            _ => "*".to_string(),
                        },
                        src,
                    ),
                    Instruction::CallVirtual {
                        receiver: Operand::Var(r),
                        method,
                        args,
                        ..
                    } if mutates_receiver_object(method) => {
                        match keyed_store_field(args) {
                            Some(field) => {
                                if let Some(Operand::Var(sv)) = args.last() {
                                    stores.push((*r, field, NodeKey::instr(block_id, idx, *sv)));
                                }
                            }
                            None => {
                                for arg in args {
                                    if let Operand::Var(sv) = arg {
                                        stores.push((
                                            *r,
                                            "*".to_string(),
                                            NodeKey::instr(block_id, idx, *sv),
                                        ));
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    _ => continue,
                };
                if let Operand::Var(sv) = src {
                    stores.push((base, field, NodeKey::instr(block_id, idx, *sv)));
                }
            }
        }
        stores
    }

    /// The base and field a heap read loads, with the node its destination
    /// defines.
    ///
    /// A literal-keyed `get` is the read paired with the keyed store above;
    /// without literal keys there is nothing to match on and the receiver keeps
    /// its own taint (see the identity-use cut).
    fn heap_load_site(
        block_id: BlockId,
        idx: usize,
        instr: &Instruction,
    ) -> Option<(VarId, String, NodeKey)> {
        let (base, field) = match instr {
            Instruction::LoadField { base, field, .. } => (*base, field.clone()),
            Instruction::LoadElement { base, index, .. } => (
                *base,
                match index {
                    Operand::StringLiteral(s) => s.clone(),
                    _ => "*".to_string(),
                },
            ),
            Instruction::CallVirtual {
                receiver: Operand::Var(r),
                method,
                args,
                ..
            } if method == "get" => (*r, keyed_load_field(args)?),
            _ => return None,
        };
        let dest = match instr {
            Instruction::LoadField { dest, .. } | Instruction::LoadElement { dest, .. } => *dest,
            Instruction::CallVirtual {
                dest: Some(dest), ..
            } => *dest,
            _ => return None,
        };
        Some((base, field, NodeKey::instr(block_id, idx, dest)))
    }
}
