// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Which operand of a call a node stands for (#282).

/// Which operand of a call a node stands for.
///
/// A method call has a receiver (`q.execute(..)`) that is not a positional
/// argument, so the two cases are separate variants instead of a magic index
/// (#282). Every serialized form writes `u32::MAX` for a receiver, the same
/// value the `svfg/v1` artifact uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ArgSlot {
    /// The call's receiver operand.
    Receiver,
    /// Zero-based positional argument.
    Arg(u32),
}

impl ArgSlot {
    /// The positional index, or `None` for a receiver.
    #[must_use]
    pub const fn index(&self) -> Option<u32> {
        match self {
            Self::Receiver => None,
            Self::Arg(slot) => Some(*slot),
        }
    }

    /// The slot for a positional index, or `None` when it does not fit `u32`.
    #[must_use]
    pub(crate) fn from_index(index: usize) -> Option<Self> {
        u32::try_from(index).ok().map(Self::Arg)
    }

    /// `svfg/v1` artifact form: `u32::MAX` marks a receiver.
    #[must_use]
    pub(crate) const fn wire_u32(&self) -> u32 {
        match self {
            Self::Receiver => u32::MAX,
            Self::Arg(slot) => *slot,
        }
    }

    /// Read the `svfg/v1` artifact form.
    #[must_use]
    pub(crate) const fn from_wire_u32(value: u32) -> Self {
        if value == u32::MAX {
            Self::Receiver
        } else {
            Self::Arg(value)
        }
    }

}
