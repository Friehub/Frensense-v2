// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The small usage predicates both guard/policy rules share.

use crate::ir::function::{FunctionIR, Instruction, Operand, Terminator, VarId};

pub(super) fn operand_is_var(op: &Operand, v: VarId) -> bool {
    matches!(op, Operand::Var(x) if *x == v)
}

pub(super) fn instruction_uses_var(instr: &Instruction, v: VarId) -> bool {
    match instr {
        Instruction::Assign { src, .. } => operand_is_var(src, v),
        Instruction::LoadField { base, .. } => *base == v,
        Instruction::StoreField { base, src, .. } => *base == v || operand_is_var(src, v),
        Instruction::LoadElement { base, index, .. } => *base == v || operand_is_var(index, v),
        Instruction::StoreElement {
            base, index, src, ..
        } => *base == v || operand_is_var(index, v) || operand_is_var(src, v),
        Instruction::StoreGlobal { src, .. } => operand_is_var(src, v),
        Instruction::CallStatic { args, .. } => args.iter().any(|a| operand_is_var(a, v)),
        Instruction::CallVirtual { receiver, args, .. } => {
            operand_is_var(receiver, v) || args.iter().any(|a| operand_is_var(a, v))
        }
        Instruction::CallPointer { func_ptr, args, .. } => {
            operand_is_var(func_ptr, v) || args.iter().any(|a| operand_is_var(a, v))
        }
        Instruction::AddressOf { src, .. } => *src == v,
        Instruction::Dereference { ptr, .. } => operand_is_var(ptr, v),
        Instruction::Cast { src, .. } => operand_is_var(src, v),
        Instruction::ExtractValue { tuple, .. } => operand_is_var(tuple, v),
        Instruction::BinaryOp { lhs, rhs, .. } => operand_is_var(lhs, v) || operand_is_var(rhs, v),
        Instruction::UnaryOp { src, .. } => operand_is_var(src, v),
        Instruction::Await { promise, .. } => operand_is_var(promise, v),
        Instruction::Yield { src, .. } => src.as_ref().is_some_and(|s| operand_is_var(s, v)),
        _ => false,
    }
}

pub(super) fn terminator_uses_var(t: &Terminator, v: VarId) -> bool {
    match t {
        Terminator::Branch { cond, .. } => operand_is_var(cond, v),
        Terminator::Switch { cond, cases, .. } => {
            operand_is_var(cond, v) || cases.iter().any(|(c, _)| operand_is_var(c, v))
        }
        Terminator::Return { src } => src.as_ref().is_some_and(|s| operand_is_var(s, v)),
        Terminator::Throw { src } => operand_is_var(src, v),
        _ => false,
    }
}

/// True when every use of `v` is an operand of a *comparison* BinaryOp
/// (verification: `security.hash(pw) !== stored`). A value that is stored,
/// passed to another call, returned, or unused fires the policy as before;
/// phi participation counts as a non-comparison use (conservative).
pub(super) fn only_used_in_comparison(ir: &FunctionIR, v: VarId) -> bool {
    let mut total = 0usize;
    let mut cmp = 0usize;
    for b in ir.blocks.values() {
        for phi in &b.phis {
            if phi.dest == v || phi.incoming.iter().any(|(_, x)| *x == v) {
                total += 1;
            }
        }
        for instr in &b.instructions {
            if !instruction_uses_var(instr, v) {
                continue;
            }
            total += 1;
            let is_cmp = if let Instruction::BinaryOp { op, lhs, rhs, .. } = instr {
                (operand_is_var(lhs, v) || operand_is_var(rhs, v))
                    && matches!(op.as_str(), "==" | "===" | "!=" | "!==" | "in" | "not in")
            } else {
                false
            };
            if is_cmp {
                cmp += 1;
            }
        }
        if terminator_uses_var(&b.terminator, v) {
            total += 1;
        }
    }
    total > 0 && total == cmp
}
