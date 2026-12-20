// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The call operands a sink site contributes to the backward walk.

use crate::graph::svfg::{ArgSlot, NodeKey};
use crate::ir::function::{BlockId, Operand, VarId};

/// The (slot, var, arg-node) triplets a call site contributes to the walk.
///
/// For virtual calls the receiver is slot `usize::MAX` (matching the forward
/// engine's arg_slots convention). It is still walked - a `new Package(taint)`
/// object carries its constructor's data into every method that acts on it -
/// but only a tainted receiver becomes a finding (#100, #133).
pub(super) fn sink_triplets(
    block: BlockId,
    idx: usize,
    receiver: Option<&Operand>,
    args: &[Operand],
) -> Vec<(ArgSlot, VarId, NodeKey)> {
    let mut triplets: Vec<(ArgSlot, VarId, NodeKey)> = Vec::new();
    if let Some(Operand::Var(r)) = receiver {
        triplets.push((ArgSlot::Receiver, *r, NodeKey::instr(block, idx, *r)));
    }
    for (slot, a) in args.iter().enumerate() {
        if let Operand::Var(v) = a
            && let Some(slot) = ArgSlot::from_index(slot)
        {
            triplets.push((slot, *v, NodeKey::instr(block, idx, *v)));
        }
    }
    triplets
}
