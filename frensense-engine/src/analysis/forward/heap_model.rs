// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The heap model the cross-function passes share: object identity
//! ([`ObjectRoot`]), the field/element stores and loads of a function, and the
//! container transforms whose result carries the source's elements.
//!
//! Split out of `edges.rs` so each pass keeps its own helpers beside it.

use rustc_hash::FxHashMap;

use super::*;

/// One interprocedural edge: `(from function, from node)` →
/// `(to function, to node)`.
pub(crate) type CrossEdge = ((usize, NodeKey), (usize, NodeKey));

// ---------------------------------------------------------------------------
// Field-sensitive cross-function heap modeling
// ---------------------------------------------------------------------------

/// SSA-anchored identity of an object: where it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ObjectRoot {
    /// A formal parameter (slot order = parameter index).
    Param(usize),
    /// An `Allocate` instruction (block, idx), a locally created object.
    Alloc(BlockId, usize),
    /// The initial/global memory state (module-level objects).
    Global,
}

/// A field write: `base.field = src` (or `base[field] = src`).
#[derive(Debug, Clone)]
pub(crate) struct FieldStore {
    pub base: VarId,
    pub field: String,
    /// The SVFG *use* node of the stored value inside the store instruction,
    /// the point where value-flow leaves the writer.
    pub src_use: NodeKey,
}

/// A field read: `dest = base.field` (or `dest = base[field]`).
#[derive(Debug, Clone)]
pub(crate) struct FieldLoad {
    pub base: VarId,
    pub field: String,
    /// The SVFG *def* node of the destination, the point where value-flow
    /// enters the reader.
    pub dest: NodeKey,
}

/// Do two field names denote the same heap slot? Exact match, or either side
/// is the dynamic-element wildcard `"*"` (an unknown index can hit any slot).
pub(crate) fn fields_match(a: &str, b: &str) -> bool {
    a == b || a == "*" || b == "*"
}

/// Map every variable to the SSA root of the object it denotes (parameter,
/// allocation site, or global state). Follows `Assign`/`Cast` chains; nothing
/// else propagates object identity (a `LoadField` result is a *field value*,
/// not the object itself, treating it as such would be unsound in the other
/// direction only for receiver-chaining, which `member_access_path` already
/// handles for sources).
pub(crate) fn object_roots(ir: &FunctionIR) -> FxHashMap<VarId, ObjectRoot> {
    let mut map: FxHashMap<VarId, ObjectRoot> = FxHashMap::default();

    for (slot, &p) in ir.parameters.iter().enumerate() {
        map.insert(p, ObjectRoot::Param(slot));
    }
    map.insert(ir.initial_memory_state, ObjectRoot::Global);

    let mut block_ids: Vec<BlockId> = ir.blocks.keys().copied().collect();
    block_ids.sort_by_key(|b| b.0);
    for &b in &block_ids {
        let blk = &ir.blocks[&b];
        for (idx, instr) in blk.instructions.iter().enumerate() {
            match instr {
                Instruction::Allocate { dest, .. } => {
                    map.insert(*dest, ObjectRoot::Alloc(b, idx));
                }
                // A container transform returns an object that carries the
                // source's elements (`arr.filter(f)`, `Promise.all(arr)`,
                // `append(a, x)`): the result denotes the same slots, so a
                // field or element store on the source reaches a read of the
                // result. Without this the promise callback's `results[1]` had
                // no object to attach its element store to.
                Instruction::CallVirtual {
                    receiver: Operand::Var(receiver),
                    method,
                    args,
                    dest: Some(dest),
                    ..
                } if copies_receiver_elements(method) => {
                    if let Some(r) = map.get(receiver).copied() {
                        map.entry(*dest).or_insert(r);
                    }
                    let _ = args;
                }
                Instruction::CallVirtual {
                    method,
                    args,
                    dest: Some(dest),
                    ..
                } if aggregates_args(method) => {
                    if let Some(Operand::Var(base)) = args.first()
                        && let Some(r) = map.get(base).copied()
                    {
                        map.entry(*dest).or_insert(r);
                    }
                }
                Instruction::CallStatic {
                    func,
                    args,
                    dest: Some(dest),
                    ..
                } if appends_to_first_arg(func) => {
                    if let Some(Operand::Var(base)) = args.first()
                        && let Some(r) = map.get(base).copied()
                    {
                        map.entry(*dest).or_insert(r);
                    }
                }
                Instruction::Assign {
                    dest,
                    src: Operand::Var(s),
                }
                | Instruction::Cast {
                    dest,
                    src: Operand::Var(s),
                    ..
                } => {
                    if let Some(r) = map.get(s).copied() {
                        // First writer wins (SSA: one def per var; multiple
                        // entries can only come from the parameter seeding,
                        // which is authoritative).
                        map.entry(*dest).or_insert(r);
                    }
                }
                // An object literal `{}` / `[]` lowers to `dest = Unknown`
                // (or a literal) with no Allocate, it is still a *fresh*
                // object. Anchor it as its own allocation site so field
                // stores into it participate in heap flow.
                Instruction::Assign {
                    dest,
                    src: Operand::Unknown,
                }
                | Instruction::Assign {
                    dest,
                    src: Operand::Null,
                }
                | Instruction::Assign {
                    dest,
                    src: Operand::StringLiteral(_),
                }
                | Instruction::Assign {
                    dest,
                    src: Operand::IntLiteral(_),
                }
                | Instruction::Assign {
                    dest,
                    src: Operand::BoolLiteral(_),
                } => {
                    map.entry(*dest).or_insert(ObjectRoot::Alloc(b, idx));
                }
                _ => {}
            }
        }
    }
    map
}

/// Array methods whose result carries the receiver's elements.
pub(crate) fn copies_receiver_elements(method: &str) -> bool {
    matches!(
        method,
        "map"
            | "flatMap"
            | "flat_map"
            | "filter"
            | "slice"
            | "concat"
            | "toSorted"
            | "toReversed"
            | "sort"
            | "reverse"
    )
}

/// Promise combinators that resolve to an array holding the argument's
/// elements.
fn aggregates_args(method: &str) -> bool {
    matches!(method, "all" | "allSettled" | "any" | "race")
}

/// `append(a, x)` returns a slice holding the first argument's elements.
fn appends_to_first_arg(func: &str) -> bool {
    func.rsplit(['.', ':']).next() == Some("append")
}

/// The variable at the start of `v`'s receiver-copy chain: a call result that
/// stands for its receiver, then the `Assign` copies of that value.
pub(crate) fn canonical_var(ir: &FunctionIR, alias: &FxHashMap<VarId, VarId>, v: VarId) -> VarId {
    let mut cur = v;
    for _ in 0..32 {
        let next = alias.get(&cur).copied().or_else(|| {
            ir.blocks.values().find_map(|blk| {
                blk.instructions.iter().find_map(|instr| match instr {
                    Instruction::Assign {
                        dest,
                        src: Operand::Var(src),
                    } if *dest == cur => Some(*src),
                    _ => None,
                })
            })
        });
        match next {
            Some(next) if next != cur => cur = next,
            _ => break,
        }
    }
    cur
}

/// Collect all field stores/loads of a function with their SVFG attachment
/// points (store: the src *use* node; load: the dest *def* node).
pub(crate) fn collect_field_ops(ir: &FunctionIR) -> (Vec<FieldStore>, Vec<FieldLoad>) {
    let mut stores = Vec::new();
    let mut loads = Vec::new();

    let mut block_ids: Vec<BlockId> = ir.blocks.keys().copied().collect();
    block_ids.sort_by_key(|b| b.0);
    for &b in &block_ids {
        let blk = &ir.blocks[&b];
        for (idx, instr) in blk.instructions.iter().enumerate() {
            match instr {
                Instruction::StoreField {
                    base,
                    field,
                    src: Operand::Var(sv),
                    ..
                } => {
                    stores.push(FieldStore {
                        base: *base,
                        field: field.clone(),
                        src_use: NodeKey::instr(b, idx, *sv),
                    });
                }
                Instruction::StoreElement {
                    base, index, src, ..
                } => {
                    if let (Operand::Var(sv), Some(field)) = (src, elem_field(index)) {
                        stores.push(FieldStore {
                            base: *base,
                            field,
                            src_use: NodeKey::instr(b, idx, *sv),
                        });
                    }
                }
                Instruction::LoadField {
                    dest, base, field, ..
                } => {
                    loads.push(FieldLoad {
                        base: *base,
                        field: field.clone(),
                        dest: NodeKey::instr(b, idx, *dest),
                    });
                }
                Instruction::LoadElement {
                    dest, base, index, ..
                } => {
                    if let Some(field) = elem_field(index) {
                        loads.push(FieldLoad {
                            base: *base,
                            field,
                            dest: NodeKey::instr(b, idx, *dest),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    (stores, loads)
}

/// Field name for an element index operand: string literal verbatim,
/// anything dynamic is the wildcard.
fn elem_field(index: &Operand) -> Option<String> {
    Some(match index {
        Operand::StringLiteral(s) => s.clone(),
        _ => "*".to_string(),
    })
}
