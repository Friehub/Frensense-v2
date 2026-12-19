// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Suppression rules for IDOR-class emitter findings.
//!
//! A taint finding for an IDOR finder is suppressed when an auth-guard branch
//! dominates the sink or the query is scoped to the authenticated principal.
//! Both mirror the authorization checker's proofs, so the taint emitter does
//! not report a duplicate `Idor` finding for a guarded negative.

use crate::analysis::taint::facts::FactTable;
use crate::ir::function::{BlockId, FunctionIR, Instruction, Operand, Terminator};

/// Is the IDOR finding at this sink suppressed by a proof the authorization
/// checker already honours?
pub(crate) fn idor_suppressed(
    ir: &FunctionIR,
    facts: &FactTable,
    block: BlockId,
    instr: &Instruction,
    slot: usize,
) -> bool {
    idor_suppressed_by_auth_guard(ir, facts, block) || idor_ownership_proven(ir, facts, instr, slot)
}

/// Is an IDOR finder's identity argument bound to the authenticated
/// principal instead of request data?
///
/// Mirrors the authorization checker's scoped proof: the query carries an
/// owner field whose value is a principal (`{ id: request.args["id"],
/// owner_id: request.user.id }`) or the keyed value itself is a principal
/// (`area=request.user.area`). Such a query is scoped to the caller and is
/// not an access-control violation, so the taint path must not emit a
/// duplicate `Idor` finding for it.
fn idor_ownership_proven(
    ir: &FunctionIR,
    facts: &FactTable,
    instr: &Instruction,
    slot: usize,
) -> bool {
    let args = match instr {
        Instruction::CallStatic { args, .. }
        | Instruction::CallVirtual { args, .. }
        | Instruction::CallPointer { args, .. } => args,
        _ => return false,
    };
    let Some(Operand::Var(arg)) = args.get(slot) else {
        return false;
    };
    if super::auth_guard::var_is_principal(ir, facts, *arg) {
        return true;
    }
    ir.blocks.values().any(|block| {
        block.instructions.iter().any(|ins| {
            let Instruction::StoreField {
                base, field, src, ..
            } = ins
            else {
                return false;
            };
            *base == *arg
                && is_owner_key(field, facts)
                && matches!(src, Operand::Var(v) if super::auth_guard::var_is_principal(ir, facts, *v))
        })
    })
}

/// Ownership field rule shared with the authorization checker: a declared
/// IDOR key or the conventional `*_id` / `*Id` / `*ID` foreign-key suffix.
fn is_owner_key(field: &str, facts: &FactTable) -> bool {
    if facts.idor_keys.contains(field) {
        return true;
    }
    field
        .strip_suffix("_id")
        .or_else(|| field.strip_suffix("Id"))
        .or_else(|| field.strip_suffix("ID"))
        .is_some_and(|root| !root.is_empty() && root != "i" && root != "_")
}

/// Suppress an IDOR-class candidate at `sink_block` when the function has
/// an *auth guard*: a branch whose condition derives from an
/// auth-vocabulary call, which dominates the sink (the query is only
/// reachable through the check) and which has a rejecting path
/// (Return/Throw) that never reaches the sink. Vocabulary:
/// `facts.auth_guard_hints`.
fn idor_suppressed_by_auth_guard(ir: &FunctionIR, facts: &FactTable, sink_block: BlockId) -> bool {
    let doms = crate::ir::control::dominators(ir);
    for (bid, block) in &ir.blocks {
        let Terminator::Branch {
            cond,
            true_block,
            false_block,
        } = &block.terminator
        else {
            continue;
        };
        // The guard must be a distinct block: a branch in the sink's own
        // block comes after the sink instruction (terminators end blocks),
        // so it cannot gate it.
        if *bid == sink_block {
            continue;
        }
        if !super::auth_guard::cond_derives_from_auth_call(ir, cond, facts) {
            continue;
        }
        // `dominators[sink]` = blocks that dominate the sink: the guard
        // block must be one of them (reflexive sets, so the `bid ==
        // sink_block` case above already excluded).
        let Some(guard_doms) = doms.get(&sink_block) else {
            continue;
        };
        if !guard_doms.contains(bid) {
            continue;
        }
        if super::auth_guard::exit_reachable_avoiding(ir, *true_block, sink_block)
            || super::auth_guard::exit_reachable_avoiding(ir, *false_block, sink_block)
        {
            return true;
        }
    }
    false
}
