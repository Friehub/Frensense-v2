// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Receiver identity across a call: a method that returns its own receiver
//! (`setCommand(x) { this.cmd = x; return this; }`) gives the call result the
//! same class, so `qb.setCommand(x).build()` resolves `build`.

use rustc_hash::{FxHashMap, FxHashSet};

use crate::ir::function::*;

use super::facts::FnFacts;

/// The internal keys of the methods whose body returns its receiver.
pub(super) fn returns_receiver(
    irs: &FxHashMap<String, &FunctionIR>,
    facts: &FxHashMap<&str, FnFacts>,
) -> FxHashSet<String> {
    irs.iter()
        .filter(|(name, ir)| {
            let Some(&recv) = ir.parameters.first() else {
                return false;
            };
            let Some(f) = facts.get(name.as_str()) else {
                return false;
            };
            // `return this;` returns a copy of the receiver, so the whole copy
            // closure of the parameter counts.
            let mut roots: FxHashSet<VarId> = FxHashSet::from_iter([recv]);
            loop {
                let mut grew = false;
                for (dest, src) in &f.aliases {
                    if roots.contains(src) && roots.insert(*dest) {
                        grew = true;
                    }
                }
                if !grew {
                    break;
                }
            }
            ir.blocks.values().any(|blk| {
                matches!(
                    &blk.terminator,
                    Terminator::Return {
                        src: Some(Operand::Var(v)),
                    } if roots.contains(v)
                )
            })
        })
        .map(|(name, _)| name.clone())
        .collect()
}
