// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The allocation and alias lattice the leak check joins over.

use crate::checks::last_segment;
use crate::checks::memory_summary::MemorySummaryRegistry;
use crate::ir::control::DomSets;
use crate::ir::function::{
    BasicBlock, BlockId, FunctionIR, Instruction, Operand, Terminator, VarId,
};
use rustc_hash::{FxHashMap, FxHashSet};

/// One tracked allocation: the call instruction's result variable plus the
/// vocabulary name that produced it.
#[derive(Clone)]
pub(super) struct Alloc {
    pub(super) name: String,
}

/// Alias edge from `src` to `dest`: value-preserving copies
/// (`Assign`/`Cast`/phi merges) and derived handles (`&p->field`,
/// loads, dereferences) alike. Resolution decides directness by
/// whether the live state binds the variable itself.
#[derive(Clone, Copy)]
pub(super) struct Edge {
    src: VarId,
    dest: VarId,
}

/// Frame-owned allocations per variable at a program point. Direct
/// bindings only: SSA copies and phi merges bind exactly the values that
/// flow there, and releases/stores remove the allocation from every
/// variable holding it.
pub(super) type PointsTo = FxHashMap<VarId, FxHashSet<VarId>>;

/// Fresh allocations (vocab from `facts`) and the alias edges between
/// variables that can denote them. Stack allocators are excluded: their
/// storage is frame-local by definition and can never leak.
pub(super) fn collect(
    ir: &FunctionIR,
    summaries: &MemorySummaryRegistry,
    facts: &crate::analysis::taint::facts::FactTable,
) -> (FxHashMap<VarId, Alloc>, Vec<Edge>) {
    let mut allocs: FxHashMap<VarId, Alloc> = FxHashMap::default();
    let mut edges: Vec<Edge> = Vec::new();
    for block in ir.blocks.values() {
        for phi in &block.phis {
            for (_, arg) in &phi.incoming {
                edges.push(Edge {
                    src: *arg,
                    dest: phi.dest,
                });
            }
        }
        for instr in &block.instructions {
            match instr {
                Instruction::CallStatic {
                    dest: Some(dest),
                    func,
                    ..
                } if summaries.returns_fresh(func) && !facts.is_stack_allocator(func) => {
                    allocs.insert(
                        *dest,
                        Alloc {
                            name: last_segment(func).to_string(),
                        },
                    );
                }
                Instruction::CallVirtual {
                    dest: Some(dest),
                    method,
                    ..
                } if summaries.returns_fresh(method) && !facts.is_stack_allocator(method) => {
                    allocs.insert(
                        *dest,
                        Alloc {
                            name: last_segment(method).to_string(),
                        },
                    );
                }
                Instruction::Assign {
                    dest,
                    src: Operand::Var(src),
                }
                | Instruction::Cast {
                    dest,
                    src: Operand::Var(src),
                    ..
                } => edges.push(Edge {
                    src: *src,
                    dest: *dest,
                }),
                Instruction::AddressOf { dest, src } => edges.push(Edge {
                    src: *src,
                    dest: *dest,
                }),
                // `ptr + OFFSET` / `(char *)ptr + n` is a derived handle to
                // the same object (allocators that hand back the address
                // past a size header). C lowers the addition as `concat`.
                Instruction::BinaryOp { dest, op, lhs, rhs }
                    if matches!(op.as_str(), "+" | "-" | "add" | "sub" | "concat") =>
                {
                    for operand in [lhs, rhs] {
                        if let Operand::Var(v) = operand {
                            edges.push(Edge {
                                src: *v,
                                dest: *dest,
                            });
                        }
                    }
                }
                Instruction::LoadField { dest, base, .. }
                | Instruction::LoadElement { dest, base, .. } => edges.push(Edge {
                    src: *base,
                    dest: *dest,
                }),
                Instruction::Dereference {
                    dest,
                    ptr: Operand::Var(v),
                    ..
                }
                | Instruction::ExtractValue {
                    dest,
                    tuple: Operand::Var(v),
                    ..
                } => edges.push(Edge {
                    src: *v,
                    dest: *dest,
                }),
                _ => {}
            }
        }
    }
    (allocs, edges)
}

/// Reverse alias graph: `dest -> [src, ...]` over every alias edge, for
/// resolving a variable the live state does not bind directly (a derived
/// handle, or a value whose binding was killed on this path).
pub(super) fn alias_parents(edges: &[Edge]) -> FxHashMap<VarId, Vec<VarId>> {
    let mut parents: FxHashMap<VarId, Vec<VarId>> = FxHashMap::default();
    for e in edges {
        parents.entry(e.dest).or_default().push(e.src);
    }
    parents
}

/// Resolve `op` to the live frame-owned allocations it may denote.
/// State-first: if the variable itself holds allocations, the callee
/// receives that very pointer value (direct). Otherwise walk the reverse
/// alias edges into the state - a derived handle or a stale copy, which
/// hands the object off when passed along. Never resurrects an
/// allocation the state no longer holds.
pub(super) fn resolve(
    op: &Operand,
    state: &PointsTo,
    parents: &FxHashMap<VarId, Vec<VarId>>,
) -> (FxHashSet<VarId>, bool) {
    let Operand::Var(v) = op else {
        return (FxHashSet::default(), false);
    };
    if let Some(set) = state.get(v) {
        return (set.clone(), true);
    }
    let mut found: FxHashSet<VarId> = FxHashSet::default();
    let mut seen: FxHashSet<VarId> = FxHashSet::default();
    let mut stack: Vec<VarId> = vec![*v];
    while let Some(u) = stack.pop() {
        for p in parents.get(&u).into_iter().flatten() {
            if !seen.insert(*p) {
                continue;
            }
            if let Some(set) = state.get(p) {
                found.extend(set.iter().copied());
            } else {
                stack.push(*p);
            }
        }
    }
    (found, false)
}

/// Drop an allocation from every variable that holds it.
pub(super) fn drop_alloc(state: &mut PointsTo, id: VarId) {
    for set in state.values_mut() {
        set.remove(&id);
    }
}

/// Statically dead edge: a branch on a literal condition (`while (1)`
/// lowering) never takes one side. Lowering parks post-loop code and
/// empty placeholder blocks behind that dead edge - propagating state
/// there would invent a function exit that no execution can reach.
pub(super) fn dead_edge(pred: &BasicBlock, succ: BlockId) -> bool {
    let Terminator::Branch {
        cond: Operand::IntLiteral(n),
        true_block,
        false_block,
    } = &pred.terminator
    else {
        return false;
    };
    if true_block == false_block {
        return false;
    }
    let taken = if *n != 0 { *true_block } else { *false_block };
    taken != succ
}

/// Union-find root of `v`'s storage cell, with path compression. Cells
/// are keyed by every member variable; an unregistered variable is its
/// own root.
pub(super) fn cell_find(cell: &mut FxHashMap<VarId, VarId>, v: VarId) -> VarId {
    let mut root = v;
    while let Some(&p) = cell.get(&root) {
        if p == root {
            break;
        }
        root = p;
    }
    let mut cur = v;
    while cur != root {
        let Some(&p) = cell.get(&cur) else {
            break;
        };
        cell.insert(cur, root);
        cur = p;
    }
    root
}

/// `a` and `b` are versions of the same storage cell.
pub(super) fn cell_union(cell: &mut FxHashMap<VarId, VarId>, a: VarId, b: VarId) {
    cell.entry(a).or_insert(a);
    cell.entry(b).or_insert(b);
    let (ra, rb) = (cell_find(cell, a), cell_find(cell, b));
    if ra != rb {
        cell.insert(rb, ra);
    }
}

/// Definition block plus the two variable groupings the check needs:
///
/// * the exit-scan *cell* - union over value-preserving edges (copies,
///   casts, phi merges) and shared source names, so SSA versions of one
///   source variable form one cell (derived handles are excluded:
///   `&p->field` is a different value, not another version of `p`);
/// * the *storage* - phi merges and shared source names only, no plain
///   copies: `q = p` gives two variables the same value, not the same
///   storage, so a proof about `q` says nothing about `p`.
pub(super) fn reaching_index(
    ir: &FunctionIR,
) -> (
    FxHashMap<VarId, BlockId>,
    FxHashMap<VarId, VarId>,
    FxHashMap<VarId, VarId>,
) {
    let mut def_block: FxHashMap<VarId, BlockId> = FxHashMap::default();
    let mut cell: FxHashMap<VarId, VarId> = FxHashMap::default();
    let mut storage: FxHashMap<VarId, VarId> = FxHashMap::default();
    let mut blocks: Vec<BlockId> = ir.blocks.keys().copied().collect();
    blocks.sort_by_key(|b| b.0);
    for bid in blocks {
        let Some(block) = ir.blocks.get(&bid) else {
            continue;
        };
        for phi in &block.phis {
            def_block.entry(phi.dest).or_insert(bid);
            for (_, arg) in &phi.incoming {
                cell_union(&mut cell, *arg, phi.dest);
                cell_union(&mut storage, *arg, phi.dest);
            }
        }
        for instr in &block.instructions {
            let Some(dest) = instr.dest() else {
                continue;
            };
            def_block.entry(dest).or_insert(bid);
            match instr {
                Instruction::Assign {
                    dest,
                    src: Operand::Var(src),
                }
                | Instruction::Cast {
                    dest,
                    src: Operand::Var(src),
                    ..
                } => cell_union(&mut cell, *src, *dest),
                _ => {
                    cell.entry(dest).or_insert(dest);
                }
            }
        }
    }
    // A shared source name is the same storage cell even when no copy
    // edge links the versions (declared, then re-assigned).
    let mut by_name: FxHashMap<String, VarId> = FxHashMap::default();
    for (v, meta) in &ir.var_metadata {
        cell.entry(*v).or_insert(*v);
        storage.entry(*v).or_insert(*v);
        if let Some(name) = &meta.source_name {
            if let Some(&first) = by_name.get(name) {
                cell_union(&mut cell, first, *v);
                cell_union(&mut storage, first, *v);
            } else {
                by_name.insert(name.clone(), *v);
            }
        }
    }
    let resolve = |mut map: FxHashMap<VarId, VarId>| {
        let members: Vec<VarId> = map.keys().copied().collect();
        let mut root_of: FxHashMap<VarId, VarId> = FxHashMap::default();
        for v in members {
            let root = cell_find(&mut map, v);
            root_of.insert(v, root);
        }
        root_of
    };
    (def_block, resolve(cell), resolve(storage))
}

/// The keys of `state` whose definitions actually reach `exit`. Per
/// storage cell only the deepest definition dominating the exit counts:
/// older versions of the cell that survived a join are stale - the
/// reaching key (or the phi at the join) carries their values - so an
/// allocation still bound only to a stale key is not live here. With no
/// reaching candidate the group is kept whole (parameters and lowering
/// temps without an indexed definition).
pub(super) fn reaching_keys(
    state: &PointsTo,
    exit: BlockId,
    doms: &DomSets,
    def_block: &FxHashMap<VarId, BlockId>,
    cell_root: &FxHashMap<VarId, VarId>,
) -> Vec<VarId> {
    let mut groups: FxHashMap<VarId, Vec<VarId>> = FxHashMap::default();
    for (v, set) in state {
        if set.is_empty() {
            continue;
        }
        let root = cell_root.get(v).copied().unwrap_or(*v);
        groups.entry(root).or_default().push(*v);
    }
    let mut keep = Vec::new();
    for keys in groups.into_values() {
        let mut deepest: Option<BlockId> = None;
        for k in &keys {
            let Some(d) = def_block.get(k).copied() else {
                continue;
            };
            if !doms.get(&exit).is_some_and(|s| s.contains(&d)) {
                continue;
            }
            // Dominators of one node are totally ordered: the deeper
            // definition is the one the current candidate dominates.
            deepest = Some(match deepest {
                None => d,
                Some(cur) if doms.get(&d).is_some_and(|s| s.contains(&cur)) => d,
                Some(cur) => cur,
            });
        }
        match deepest {
            None => keep.extend(keys),
            Some(best) => keep.extend(keys.into_iter().filter(|k| def_block.get(k) == Some(&best))),
        }
    }
    keep
}

/// Add the allocations live at `exit` that reach it (see
/// [`reaching_keys`]).
pub(super) fn extend_leaks(
    leaked: &mut FxHashSet<VarId>,
    state: &PointsTo,
    exit: BlockId,
    doms: &DomSets,
    def_block: &FxHashMap<VarId, BlockId>,
    cell_root: &FxHashMap<VarId, VarId>,
) {
    for k in reaching_keys(state, exit, doms, def_block, cell_root) {
        if let Some(set) = state.get(&k) {
            leaked.extend(set.iter().copied());
        }
    }
}

/// Allocations bound to any version of `v`'s storage (phi-linked
/// versions and shared source names) in `state`.
pub(super) fn storage_held(
    state: &PointsTo,
    storage: &FxHashMap<VarId, VarId>,
    v: VarId,
) -> Vec<VarId> {
    let root = storage.get(&v).copied().unwrap_or(v);
    let mut out = Vec::new();
    for (k, set) in state {
        if !set.is_empty() && storage.get(k).copied().unwrap_or(*k) == root {
            out.extend(set.iter().copied());
        }
    }
    out
}

/// On an edge proven to hold `a == b`, allocations bound to exactly one
/// of the two are dropped: one pointer value cannot be a live object on
/// one side and a different object (or non-heap address) on the other.
pub(super) fn identity_kill(state: &mut PointsTo, a: VarId, b: VarId) {
    let a_held = state.get(&a).cloned().unwrap_or_default();
    let b_held = state.get(&b).cloned().unwrap_or_default();
    let mut dead: Vec<VarId> = a_held.difference(&b_held).copied().collect();
    dead.extend(b_held.difference(&a_held).copied());
    for id in dead {
        drop_alloc(state, id);
    }
}
