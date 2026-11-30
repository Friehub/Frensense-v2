// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Missing release of memory after its effective lifetime (CWE-401).
//!
//! Path-sensitive may-leak accounting over the intraprocedural CFG: an
//! allocation is reported when some concrete path reaches function exit
//! with the allocation still frame-owned - never released, returned, or
//! stored anywhere that outlives the call.
//!
//! Lang declares / corpus teaches / engine computes: which calls allocate
//! fresh memory and which consume their arguments comes from the
//! lang-declared memory vocabulary seeded into the
//! [`crate::analysis::taint::facts::FactTable`] and
//! merged into the registry (`MemorySummaryRegistry::from_facts` -
//! spec vocab plus bundle-learned contracts), never from hardcoded names
//! here. Stack allocators (`alloca` and friends) come from
//! `FactTable::stack_allocators` (default-pack-seeded since Phase 6.5)
//! and are never leak candidates: their storage dies with the frame. The
//! analysis itself (join, phi merge, escape, null-guard skip) is the
//! stable engine "how".
//!
//! Zero-FP by construction:
//! - The live state is a flow-sensitive variable -> allocations map:
//!   SSA copies bind the values that actually flow there and phi nodes
//!   merge per-edge, so a `free(phi)` or `store(phi)` sees every
//!   allocation the merge can carry.
//! - Exit states are may-live (union join over predecessors): a finding
//!   means an actual path to `return` exists on which nothing released
//!   the allocation.
//! - Ownership escapes remove the candidate: returned operands, values
//!   stored to fields/elements/globals, ownership assigned to a
//!   parameter, derived handles (`&p->field` / load chains) passed to
//!   callees, and arguments the callee's contract consumes. Direct
//!   pointer arguments to unknown callees keep frame ownership; a pointer
//!   retained by an unsummarized callee may therefore be reported as a leak.
//! - A branch whose condition compares an allocation against NULL
//!   (`== NULL`, `!= NULL`, `!p`) kills it on the null edge: the failed
//!   allocation path is not a live object. The proof covers every
//!   version of that *storage* (SSA re-assignments and the phi that
//!   merges them): a stale binding a loop join carried along cannot hold
//!   a live object where the storage itself is NULL. Pointer identity
//!   guards (`p != buf` taken false) likewise drop allocations bound to
//!   one side only - `buf` (a stack buffer) holds none, so the edge
//!   cannot carry the heap object.
//! - A branch on a literal condition (`while (1)` lowering) propagates
//!   only along the statically live edge; the placeholder block on the
//!   dead edge is unreachable code, not a function exit.
//! - The exit scan counts only *reaching* definitions: per storage cell
//!   (SSA versions of one variable, grouped by copy/phi edges and shared
//!   source name), only the deepest definition that dominates the exit is
//!   live there. Stale versions a loop join carried into an earlier
//!   block's state are superseded by the reaching key (or its phi), so
//!   their lingering bindings are not separate leaks.
//! - Unknown (unsummarized) callees consume nothing.

use rustc_hash::{FxHashMap, FxHashSet};

use crate::checks::CheckerFinding;
mod lattice;
mod transfer;

#[cfg(test)]
mod doc_tests;
#[cfg(test)]
mod tests;

use crate::checks::Provenance;
use crate::checks::memory_summary::MemorySummaryRegistry;
use crate::ir::control::dominators;
use crate::ir::function::{BlockId, FunctionIR, Instruction, Terminator, VarId};

use self::lattice::*;
use self::transfer::*;

/// Run the allocation-lifetime check over one function.
///
/// ```text
/// use frensense_engine::checks::memory_summary::{CapacitySpec, MemorySummary, MemorySummaryRegistry};
/// use frensense_engine::analysis::taint::facts::FactTable;
/// use frensense_engine::harness::lower_source;
///
/// // `malloc` returns fresh memory, `free` consumes parameter 0.
/// let mut summaries = MemorySummaryRegistry::default();
/// summaries.summaries.insert("malloc".into(), MemorySummary {
///     returns_fresh: true,
///     return_capacity: CapacitySpec::Unknown,
///     consumes_params: vec![],
///     out_params_fresh: vec![],
/// });
/// summaries.summaries.insert("free".into(), MemorySummary {
///     returns_fresh: false,
///     return_capacity: CapacitySpec::Unknown,
///     consumes_params: vec![0],
///     out_params_fresh: vec![],
/// });
/// let rules = |src: &str| -> Vec<String> {
///     let fns = lower_source("t.c", src, "c").unwrap();
///     frensense_engine::checks::leak::check(&fns["f"], &summaries, &FactTable::default())
///         .into_iter()
///         .map(|f| f.rule)
///         .collect()
/// };
///
/// assert_eq!(rules("void f(void) { char *p = malloc(8); p[0] = 1; }"), ["memory_leak"]);
/// // Released on the only path: no leak.
/// assert!(rules("void f(void) { char *p = malloc(8); free(p); }").is_empty());
/// ```
pub(crate) fn check(
    ir: &FunctionIR,
    summaries: &MemorySummaryRegistry,
    facts: &crate::analysis::taint::facts::FactTable,
) -> Vec<CheckerFinding> {
    let (allocs, edges) = collect(ir, summaries, facts);
    if allocs.is_empty() {
        return Vec::new();
    }
    let parents = alias_parents(&edges);

    // Definition index for branch-condition inspection (null guards).
    let mut defs: FxHashMap<VarId, &Instruction> = FxHashMap::default();
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            match instr {
                Instruction::Assign { dest, .. }
                | Instruction::Cast { dest, .. }
                | Instruction::BinaryOp { dest, .. }
                | Instruction::UnaryOp { dest, .. }
                | Instruction::CallStatic {
                    dest: Some(dest), ..
                }
                | Instruction::LoadField { dest, .. }
                | Instruction::LoadElement { dest, .. }
                | Instruction::AddressOf { dest, .. } => {
                    defs.insert(*dest, instr);
                }
                _ => {}
            }
        }
    }

    // Destinations that outlive the call: parameters, and names that no
    // declaration in this body binds (file-scope statics, `extern`
    // globals, `environ`). Assigning an allocation to either hands it
    // over, exactly like a store to a field.
    let mut params: FxHashSet<VarId> = ir.parameters.iter().copied().collect();
    for (var, meta) in &ir.var_metadata {
        if meta.source_name.is_some() && !meta.declared && !meta.is_memory_state {
            params.insert(*var);
        }
    }

    // Reaching-definition index for the exit scan: dominators plus the
    // storage-cell grouping of SSA versions.
    let doms = dominators(ir);
    let (def_block, cell_root, storage) = reaching_index(ir);

    // Per-block exit state (variable -> live allocations), Jacobi rounds
    // from the bottom, capped like the value analysis.
    let mut out_state: FxHashMap<BlockId, PointsTo> = FxHashMap::default();
    let max_iters = 64 * (ir.blocks.len() + 1);
    for _ in 0..max_iters {
        let mut next: FxHashMap<BlockId, PointsTo> = FxHashMap::default();
        for (bid, block) in &ir.blocks {
            let mut state = join_edges(ir, &defs, &parents, &storage, &out_state, *bid, facts);
            transfer(summaries, &allocs, &parents, &params, block, &mut state);
            next.insert(*bid, state);
        }
        if next == out_state {
            break;
        }
        out_state = next;
    }

    // Final pass over converged states: leaks are allocations still live
    // at a `return` after the return operand's own escape.
    let mut leaked: FxHashSet<VarId> = FxHashSet::default();
    for (bid, block) in &ir.blocks {
        let mut state = join_edges(ir, &defs, &parents, &storage, &out_state, *bid, facts);
        transfer(summaries, &allocs, &parents, &params, block, &mut state);
        // A block that ends the process (`exit`, `abort`, ...) is not a
        // function exit: nothing outlives it, so nothing leaks past it.
        if crate::checks::noreturn::block_diverges(block) {
            continue;
        }
        // Explicit returns and fall-off-the-end blocks (`Terminator::None`,
        // void functions with no trailing `return`) are function exits.
        match &block.terminator {
            Terminator::Return { src } => {
                if let Some(op) = src {
                    let (ids, _) = resolve(op, &state, &parents);
                    for id in ids {
                        drop_alloc(&mut state, id);
                    }
                }
                extend_leaks(&mut leaked, &state, *bid, &doms, &def_block, &cell_root);
            }
            Terminator::None => {
                extend_leaks(&mut leaked, &state, *bid, &doms, &def_block, &cell_root);
            }
            _ => {}
        }
    }

    let mut out = Vec::new();
    let mut emitted: FxHashSet<VarId> = FxHashSet::default();
    for id in leaked {
        let Some(alloc) = allocs.get(&id) else {
            continue;
        };
        if !emitted.insert(id) {
            continue;
        }
        let span = ir.var_span(id);
        out.push(CheckerFinding {
            provenance: Provenance::Spec,
            function: ir.name.clone(),
            rule: frensense_lang::rules::MEMORY_LEAK.to_string(),
            message: String::new(),
            params: vec![("alloc", alloc.name.clone())],
            span,
            severity: String::new(),
        });
    }
    out
}
