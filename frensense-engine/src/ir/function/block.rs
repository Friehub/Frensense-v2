// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Methods split out of `function.rs` to keep that module readable.

use super::*;

impl BasicBlock {
    /// Creates an empty block with the given id: no phis, no instructions, [`Terminator::None`] and no edges.
    pub(crate) fn new(id: BlockId) -> Self {
        Self {
            id,
            phis: Vec::new(),
            instructions: Vec::new(),
            terminator: Terminator::None,
            predecessors: Vec::new(),
            successors: Vec::new(),
        }
    }
}
