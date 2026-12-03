// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Which variables an instruction or terminator reads.
//!
//! Split out of [`super`]: the SVFG builder decides edges, these decide
//! operands. Memory-state consumers are also enumerated here, because a
//! use of `mem_in` is a use edge like any other.

use crate::ir::function::*;

/// Does this instruction define a boolean *payload* rather than a
/// transformed copy of its operands' bytes?
///
/// Comparisons (`==`, `<`, `in`, `instanceof`, ...) and boolean
/// negation always print as `"true"`/`"false"`, so taint on the
/// operands cannot reach a consumer of the destination. Operators that
/// yield an operand's value (`||`, `&&`, arithmetic/string `+`) are
/// deliberately excluded - their destinations do carry payload bytes.
pub(crate) fn defines_boolean_payload(instr: &Instruction) -> bool {
    match instr {
        Instruction::BinaryOp { op, .. } => matches!(
            op.as_str(),
            "==" | "==="
                | "!="
                | "!=="
                | "<"
                | "<="
                | ">"
                | ">="
                | "in"
                | "not in"
                | "instanceof"
                | "is"
                | "is not"
        ),
        Instruction::UnaryOp { op, .. } => matches!(op.as_str(), "!" | "not"),
        _ => false,
    }
}

/// Returns the `mem_in` VarId if this instruction consumes a memory state.
pub(crate) fn instruction_mem_in(instr: &Instruction) -> Option<VarId> {
    match instr {
        Instruction::LoadField { mem_in, .. }
        | Instruction::StoreField { mem_in, .. }
        | Instruction::LoadElement { mem_in, .. }
        | Instruction::StoreElement { mem_in, .. }
        | Instruction::LoadGlobal { mem_in, .. }
        | Instruction::StoreGlobal { mem_in, .. }
        | Instruction::CallStatic { mem_in, .. }
        | Instruction::CallVirtual { mem_in, .. }
        | Instruction::CallPointer { mem_in, .. }
        | Instruction::Allocate { mem_in, .. }
        | Instruction::Dereference { mem_in, .. }
        | Instruction::Await { mem_in, .. }
        | Instruction::Yield { mem_in, .. } => Some(*mem_in),
        _ => None,
    }
}

/// Alias kept for readability at the call site.
pub(crate) fn instruction_uses_mem(instr: &Instruction) -> bool {
    instruction_mem_in(instr).is_some()
}

pub(crate) fn terminator_uses(term: &Terminator) -> Vec<VarId> {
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
