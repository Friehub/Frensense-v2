// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Element calls and the variable paths they address: `table[0](x)` resolves
//! through the slot's store, and two loads of `this.cfg.tables` compare equal
//! although the lowering gave each its own temporary.
//!
//! Split out of `builder.rs` to keep that file under its size limit.

use crate::ir::function::*;

use super::facts::FnFacts;
use super::CallGraphBuilder;

impl<'a> CallGraphBuilder<'a> {
    /// The function a container element names: `engine.table[0] = handler;
    /// engine.table[0](x)`. The store's source is the function value, so its
    /// alias chain answers with the callee.
    pub(super) fn element_fn_ref(
        &self,
        ir: &FunctionIR,
        f: &FnFacts,
        receiver: VarId,
        field: &str,
    ) -> Option<String> {
        // The receiver is a fresh temp for the same field path as the store's
        // base (`rb.slots` loaded twice gives two vars), so compare paths.
        let path = self.field_path(ir, f, receiver);
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                if let Instruction::StoreField {
                    base,
                    field: stored,
                    src: Operand::Var(src),
                    ..
                } = instr
                    && stored == field
                    && self.field_path(ir, f, *base) == path
                    && let Some(fun) = self.follow_alias_to_fn(*src, f)
                {
                    return Some(fun);
                }
            }
        }
        None
    }

    /// `v` as (alias root, field path): `this.cfg.tables` gives
    /// `(this, ["cfg", "tables"])`. Two temps for the same expression compare
    /// equal even though their variable ids differ.
    fn field_path(&self, ir: &FunctionIR, f: &FnFacts, v: VarId) -> (VarId, Vec<String>) {
        let mut fields = Vec::new();
        let mut cur = self.alias_root(f, v);
        for _ in 0..32 {
            match ir.def_instruction(cur) {
                Some(Instruction::LoadField { base, field, .. }) => {
                    fields.push(field.clone());
                    cur = self.alias_root(f, *base);
                }
                _ => break,
            }
        }
        fields.reverse();
        (cur, fields)
    }

    /// Follow `v`'s alias chain to a class allocation, if any.
    pub(super) fn follow_alias_to_class(&self, v: VarId, f: &FnFacts) -> Option<String> {
        let mut cur = v;
        let mut hops = 0;
        loop {
            if let Some(c) = f.classes.get(&cur) {
                return Some(c.clone());
            }
            let next = f.aliases.get(&cur)?;
            if *next == cur {
                return None;
            }
            if hops > 32 {
                crate::telemetry::Cap::CallgraphHops.record();
                return None;
            }
            cur = *next;
            hops += 1;
        }
    }

    /// The variable at the end of `v`'s copy chain.
    pub(super) fn alias_root(&self, f: &FnFacts, v: VarId) -> VarId {
        let mut cur = v;
        for _ in 0..32 {
            match f.aliases.get(&cur) {
                Some(&next) if next != cur => cur = next,
                _ => break,
            }
        }
        cur
    }
}

/// True when `name` names a constructor by convention: one plain identifier
/// with an upper-case first letter (`new QueryBuilder()` lowers to a static
/// call spelled `QueryBuilder`).
pub(super) fn is_constructor_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => first.is_ascii_uppercase() && chars.all(|c| c.is_alphanumeric() || c == '_'),
        None => false,
    }
}
