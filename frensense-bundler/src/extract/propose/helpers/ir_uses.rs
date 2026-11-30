// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Small IR usage predicates the proposal helpers share.

use frensense_engine::ir::function::{Instruction, Operand, VarId};

pub(super) fn operand_in_instr(instr: &Instruction, v: VarId) -> bool {
    let eq = |op: &Operand| matches!(op, Operand::Var(x) if *x == v);
    match instr {
        Instruction::Assign { src, .. }
        | Instruction::Cast { src, .. }
        | Instruction::UnaryOp { src, .. } => eq(src),
        Instruction::BinaryOp { lhs, rhs, .. } => eq(lhs) || eq(rhs),
        Instruction::LoadField { base, .. } => *base == v,
        Instruction::StoreField { base, src, .. } => *base == v || eq(src),
        Instruction::LoadElement { base, index, .. } => *base == v || eq(index),
        Instruction::StoreElement {
            base, index, src, ..
        } => *base == v || eq(index) || eq(src),
        Instruction::CallStatic { args, .. } => args.iter().any(eq),
        Instruction::CallVirtual { receiver, args, .. } => eq(receiver) || args.iter().any(eq),
        Instruction::CallPointer { func_ptr, args, .. } => eq(func_ptr) || args.iter().any(eq),
        Instruction::AddressOf { src, .. } => *src == v,
        Instruction::Dereference { ptr, .. } => eq(ptr),
        Instruction::ExtractValue { tuple, .. } => eq(tuple),
        Instruction::Await { promise, .. } => eq(promise),
        Instruction::Yield { src, .. } => src.as_ref().is_some_and(eq),
        _ => false,
    }
}

pub(super) fn push_all_arg_vars(out: &mut rustc_hash::FxHashSet<VarId>, args: &[Operand]) {
    for op in args {
        if let Operand::Var(v) = op {
            out.insert(*v);
        }
    }
}
