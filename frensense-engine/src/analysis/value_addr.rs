// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Variables whose address escapes the function.
//!
//! A pointer holder can write through `&x`, so the lattice cannot call `x`
//! attacker-independent from a literal the function assigned earlier. Kept
//! beside `value.rs` so that file stays under its size limit.

use crate::ir::function::*;
use rustc_hash::FxHashSet;

/// Every `v` with an `AddressOf { src: v }` in `ir`.
pub(super) fn address_taken(ir: &FunctionIR) -> FxHashSet<VarId> {
    ir.blocks
        .values()
        .flat_map(|blk| blk.instructions.iter())
        .filter_map(|instr| match instr {
            Instruction::AddressOf { src, .. } => Some(*src),
            _ => None,
        })
        .collect()
}
