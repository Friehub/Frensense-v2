// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Pass 3: field-sensitive heap edges (`store.src -> load.dest`).
//!
//! Split out of `svfg.rs` so the builder keeps the passes it owns visible and
//! the store/load matching lives beside the helpers it consults.

use crate::ir::function::*;
use rustc_hash::FxHashMap;

use super::positional::{PositionalLists, mutates_receiver_object};
use super::{EdgeClass, NodeKey, SvfgBuilder, keyed::keyed_load_field, keyed::keyed_store_field};

/// Free-function append builtins (`append(dst, x)` in Go): argument 0 is the
/// container, the rest the values it now holds. Go's `append` is a builtin, not
/// a method, so the receiver-mutating method list never sees it.
fn appends_to_first_arg(func: &str) -> bool {
    func.rsplit(['.', ':']).next() == Some("append")
}

/// Array methods whose result carries the receiver's elements.
fn copies_receiver_elements(method: &str) -> bool {
    matches!(
        method,
        "map" | "flatMap" | "flat_map" | "filter" | "slice" | "concat" | "toSorted" | "toReversed"
            | "sort"
            | "reverse"
    )
}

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
        // `xs.map(f)`, `xs.filter(f)` and `xs.slice(..)` return a NEW container.
        // Its elements are the receiver's (or a transforming callback's), so a
        // read of the result is answered from the receiver's stores.
        let shapes = self.element_copies(block_ids);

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
                for read_base in Self::element_source(base, &shapes) {
                    for (sbase, sfield, src_use_key) in &stores {
                        if sfield != &field && field != "*" && sfield != "*" {
                            continue; // field-sensitive: exact match or a wildcard side
                        }
                        if *sbase != read_base && !self.may_alias_cached(*sbase, read_base) {
                            continue;
                        }
                        self.graph.add_typed_edge(
                            *src_use_key,
                            load_dest_key,
                            EdgeClass::Heap,
                        );
                    }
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
                    // Go's `append` is a builtin: argument 0 is the container
                    // and every later argument is a value it now holds.
                    Instruction::CallStatic { func, args, .. } if appends_to_first_arg(func) => {
                        if let Some(Operand::Var(base)) = args.first() {
                            for arg in args.iter().skip(1) {
                                if let Operand::Var(sv) = arg {
                                    stores.push((
                                        *base,
                                        "*".to_string(),
                                        NodeKey::instr(block_id, idx, *sv),
                                    ));
                                }
                            }
                        }
                        continue;
                    }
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
        // `Object.assign(dst, src)` copies src's fields onto dst. The call
        // names no storage, so a later `dst.field` read found nothing. Every
        // field store the function makes on `src` is repeated on `dst`.
        let mut copies: Vec<(VarId, String, NodeKey)> = Vec::new();
        for &block_id in block_ids {
            let block = &self.ir.blocks[&block_id];
            for instr in &block.instructions {
                let Instruction::CallVirtual {
                    method, args, ..
                } = instr
                else {
                    continue;
                };
                if method != "assign" {
                    continue;
                }
                let (Some(Operand::Var(dst)), Some(Operand::Var(src))) = (
                    args.first(),
                    args.get(1),
                ) else {
                    continue;
                };
                for (sbase, field, key) in &stores {
                    if *sbase == *src {
                        copies.push((*dst, field.clone(), *key));
                    }
                }
            }
        }
        stores.extend(copies);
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

    /// Containers whose elements a call result carries: `dest` -> `receiver`.
    ///
    /// A transforming library call returns a fresh container, so the result has
    /// no points-to location holding the receiver's elements and an element
    /// read of it finds no store (issues #107 and #197). Linking the result to
    /// the receiver's own stores is exact for `filter`, `slice` and `concat`,
    /// and an over-approximation for `map`/`sort`/`reverse`: a transforming
    /// callback keeps the flow, a sanitising one is reported.
    fn element_copies(&self, block_ids: &[BlockId]) -> FxHashMap<VarId, VarId> {
        let mut copies = FxHashMap::default();
        for &block_id in block_ids {
            let Some(block) = self.ir.blocks.get(&block_id) else {
                continue;
            };
            for instr in &block.instructions {
                if let Instruction::CallVirtual {
                    receiver: Operand::Var(receiver),
                    method,
                    dest: Some(dest),
                    ..
                } = instr
                    && copies_receiver_elements(method)
                {
                    copies.insert(*dest, *receiver);
                }
                // `Promise.all([a, b])` resolves to an array with the same
                // element slots: the callback's element read finds the array's
                // stores.
                if let Instruction::CallVirtual {
                    method,
                    args,
                    dest: Some(dest),
                    ..
                } = instr
                    && matches!(method.as_str(), "all" | "allSettled" | "any" | "race")
                    && let Some(Operand::Var(base)) = args.first()
                {
                    copies.insert(*dest, *base);
                }
                // `a = append(a, x)` returns a slice holding the old elements
                // plus the new ones; a read of the result is answered from the
                // container argument's stores.
                if let Instruction::CallStatic {
                    func,
                    args,
                    dest: Some(dest),
                    ..
                } = instr
                    && appends_to_first_arg(func)
                    && let Some(Operand::Var(base)) = args.first()
                {
                    copies.insert(*dest, *base);
                }
            }
        }
        // The result reaches later reads through SSA copies (`const arr = ..`),
        // so follow them to the container the elements came from.
        for _ in 0..8 {
            let mut grew = false;
            for &block_id in block_ids {
                let Some(block) = self.ir.blocks.get(&block_id) else {
                    continue;
                };
                for instr in &block.instructions {
                    if let Instruction::Assign {
                        dest,
                        src: Operand::Var(src),
                    } = instr
                        && let Some(&source) = copies.get(src)
                        && copies.insert(*dest, source).is_none()
                    {
                        grew = true;
                    }
                }
            }
            if !grew {
                break;
            }
        }
        copies
    }

    /// `var` and the containers its elements come from, nearest first.
    ///
    /// `[t].map(f).filter(g)` reads the result of `filter`, whose elements come
    /// from the `map` result, whose elements come from the literal. The chain
    /// is capped because a malformed IR could cycle.
    fn element_source(var: VarId, copies: &FxHashMap<VarId, VarId>) -> Vec<VarId> {
        let mut out = vec![var];
        let mut current = var;
        for _ in 0..8 {
            let Some(&next) = copies.get(&current) else {
                break;
            };
            if out.contains(&next) {
                break;
            }
            out.push(next);
            current = next;
        }
        out
    }

}

#[cfg(test)]
#[path = "element_copy_tests.rs"]
mod element_copy_tests;
