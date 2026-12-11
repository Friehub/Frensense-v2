// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The reserved [`NodeKey`] values, named in one place.
//!
//! A few graph nodes belong to no instruction: a call site has its own node,
//! a terminator uses values, and a formal parameter is registered before the
//! body is walked. Those sat at `usize::MAX`, `usize::MAX - 1` and
//! `usize::MAX - 2` as bare numbers in the builder and in the artifact codec.
//! They stay encoded the same way on the wire, but every reader now asks
//! [`NodeKey::role`] instead of comparing magic numbers.

use super::{NodeKey, VarId};
use crate::ir::function::BlockId;

/// `instr_idx` of a terminator's use node.
pub(crate) const TERMINATOR_INSTR: usize = usize::MAX - 1;
/// `instr_idx` of the first formal parameter; later ones count down.
pub(crate) const PARAM_SLOT_BASE: usize = usize::MAX - 2;
/// How many formal-parameter slots the reserved band holds, the initial
/// memory state included. Kept below `artifact::SENTINEL_BAND` so a reserved
/// key keeps its identity on the `svfg/v1` wire.
pub(crate) const PARAM_SLOTS: usize = 1000;
/// Lowest `instr_idx` that is a parameter slot rather than a real instruction.
pub(crate) const PARAM_BAND_START: usize = PARAM_SLOT_BASE - (PARAM_SLOTS - 1);
/// `VarId` of a call site's own node.
pub(crate) const CALL_SITE_VAR: VarId = VarId(usize::MAX);

/// What a [`NodeKey`] stands for.
///
/// `#[non_exhaustive]`: a future node kind may need its own role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRole {
    /// A value one instruction defines or uses.
    Var,
    /// A call site's own node, which carries the call's operands.
    CallSite,
    /// A terminator's use of a value.
    TerminatorUse,
    /// A formal parameter or the initial memory state, by registration order.
    Param {
        /// Distance from the first formal parameter.
        slot: usize,
    },
}

impl NodeKey {
    /// The node of a call site itself.
    pub(crate) fn call_site(block: BlockId, instr_idx: usize) -> Self {
        Self::instr(block, instr_idx, CALL_SITE_VAR)
    }

    /// A terminator's use of `var`.
    pub(crate) fn terminator_use(block: BlockId, var: VarId) -> Self {
        Self::instr(block, TERMINATOR_INSTR, var)
    }

    /// The `slot`-th formal parameter (slot 0 is the initial memory state when
    /// the function has no parameters).
    pub(crate) fn param(block: BlockId, slot: usize, var: VarId) -> Self {
        Self::instr(block, PARAM_SLOT_BASE - slot, var)
    }

    /// What this key stands for.
    ///
    /// A caller that reads the graph no longer has to know the reserved
    /// indices: `key.role() == KeyRole::CallSite` replaces a comparison with
    /// `VarId(usize::MAX)`.
    #[must_use]
    pub fn role(&self) -> KeyRole {
        match self.instr_idx {
            Some(TERMINATOR_INSTR) => KeyRole::TerminatorUse,
            Some(idx) if (PARAM_BAND_START..=PARAM_SLOT_BASE).contains(&idx) => {
                KeyRole::Param {
                    slot: PARAM_SLOT_BASE - idx,
                }
            }
            _ if self.var == CALL_SITE_VAR => KeyRole::CallSite,
            _ => KeyRole::Var,
        }
    }
}
