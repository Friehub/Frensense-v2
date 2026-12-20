// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Per-function value classification for the money check: which variables
//! hold monetary values (including minor units), which carry a currency code,
//! which hold binary floats, and where a float came from.

use super::names::{
    currency_code, float_literal, is_float_conversion, is_float_type, is_monetary_name,
    is_money_name,
};
use crate::analysis::forward::predicates::receiver_call_path;
use crate::checks::last_segment;
use crate::ir::function::{FunctionIR, Instruction, Operand, VarId};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub(super) struct ValueKinds {
    /// Monetary values in floating-point-compatible representation (excludes
    /// explicit minor-unit names, which the float-storage rule leaves alone).
    pub(super) money: FxHashSet<VarId>,
    /// All monetary values, including integer minor units. Used by the
    /// arithmetic rules where cents are normal money.
    pub(super) monetary: FxHashSet<VarId>,
    /// Variable -> ISO currency code inferred from its name or operands.
    pub(super) currencies: FxHashMap<VarId, String>,
    pub(super) floats: FxHashSet<VarId>,
    /// Variable -> conversion API that produced its value through copies.
    pub(super) float_from: FxHashMap<VarId, String>,
}

impl ValueKinds {
    pub(super) fn analyze(ir: &FunctionIR) -> Self {
        let mut kinds = Self::seed_metadata(ir);
        for _ in 0..8 {
            let mut changed = false;
            for block in ir.blocks.values() {
                for ins in &block.instructions {
                    changed |= kinds.step(ir, ins);
                }
            }
            if !changed {
                break;
            }
        }
        kinds
    }

    fn seed_metadata(ir: &FunctionIR) -> Self {
        let mut kinds = Self::default();
        for (v, meta) in &ir.var_metadata {
            if meta.is_memory_state {
                continue;
            }
            if let Some(name) = &meta.source_name {
                if is_money_name(name) {
                    kinds.money.insert(*v);
                }
                if is_monetary_name(name) {
                    kinds.monetary.insert(*v);
                    if let Some(code) = currency_code(name) {
                        kinds.currencies.insert(*v, code);
                    }
                }
            }
            if let Some(ty) = &meta.type_name
                && is_float_type(ty)
            {
                kinds.floats.insert(*v);
            }
        }
        kinds
    }

    fn step(&mut self, ir: &FunctionIR, ins: &Instruction) -> bool {
        match ins {
            Instruction::Assign { dest, src } => self.step_copy(*dest, src),
            Instruction::LoadField { dest, field, .. } => {
                let mut changed = false;
                if is_money_name(field) && self.money.insert(*dest) {
                    changed = true;
                }
                if is_monetary_name(field) && self.monetary.insert(*dest) {
                    changed = true;
                }
                if let Some(code) = currency_code(field)
                    && !self.currencies.contains_key(dest)
                {
                    self.currencies.insert(*dest, code);
                    changed = true;
                }
                changed
            }
            Instruction::Cast {
                dest,
                src,
                target_type,
            } => {
                let mut changed = false;
                if is_float_type(target_type) && self.floats.insert(*dest) {
                    changed = true;
                }
                if let Operand::Var(v) = src {
                    changed |= self.copy_kind(*dest, *v);
                }
                changed
            }
            Instruction::UnaryOp { dest, src, .. } => self.step_unary(*dest, src),
            Instruction::BinaryOp {
                dest, op, lhs, rhs, ..
            } => self.step_binary(ir, *dest, op, lhs, rhs),
            Instruction::CallStatic {
                dest, func, args, ..
            } => dest.is_some_and(|d| self.step_static_call(d, func, args)),
            Instruction::CallVirtual {
                dest,
                method,
                receiver,
                args,
                ..
            } => dest.is_some_and(|d| self.step_virtual_call(ir, d, method, receiver, args)),
            _ => false,
        }
    }

    fn step_copy(&mut self, dest: VarId, src: &Operand) -> bool {
        match src {
            Operand::Var(v) => self.copy_kind(dest, *v),
            other => float_literal(other).is_some() && self.floats.insert(dest),
        }
    }

    fn step_unary(&mut self, dest: VarId, src: &Operand) -> bool {
        let Operand::Var(v) = src else {
            return false;
        };
        self.copy_kind(dest, *v)
    }

    /// Propagate floatness, money-ness, currency and float origin from `src`
    /// to `dest`.
    fn copy_kind(&mut self, dest: VarId, src: VarId) -> bool {
        let mut changed = false;
        if self.floats.contains(&src) && self.floats.insert(dest) {
            changed = true;
        }
        if self.money.contains(&src) && self.money.insert(dest) {
            changed = true;
        }
        if self.monetary.contains(&src) && self.monetary.insert(dest) {
            changed = true;
        }
        if let Some(code) = self.currencies.get(&src).cloned()
            && !self.currencies.contains_key(&dest)
        {
            self.currencies.insert(dest, code);
            changed = true;
        }
        if let Some(origin) = self.float_from.get(&src).cloned()
            && self.float_from.insert(dest, origin).is_none()
        {
            changed = true;
        }
        changed
    }

    fn step_binary(
        &mut self,
        ir: &FunctionIR,
        dest: VarId,
        op: &str,
        lhs: &Operand,
        rhs: &Operand,
    ) -> bool {
        if !arithmetic_op(op) {
            return false;
        }
        let float_operand = |o: &Operand| match o {
            Operand::Var(v) => self.floats.contains(v),
            _ => float_literal(o).is_some(),
        };
        // Python and both JavaScript dialects make `/` produce a float even
        // for integer operands; Go/Rust/C integer division does not.
        let dynamic_division =
            op == "/" && matches!(ir.language.as_str(), "python" | "typescript" | "javascript");
        let is_float = float_operand(lhs) || float_operand(rhs) || dynamic_division;
        let mut changed = is_float && self.floats.insert(dest);

        let monetary = self.operand_monetary(lhs) || self.operand_monetary(rhs);
        if monetary && self.monetary.insert(dest) {
            changed = true;
        }
        let currency = merge_currencies([
            self.operand_currency(lhs).as_deref(),
            self.operand_currency(rhs).as_deref(),
        ]);
        if let Some(code) = currency
            && !self.currencies.contains_key(&dest)
        {
            self.currencies.insert(dest, code);
            changed = true;
        }
        changed
    }

    fn step_static_call(&mut self, dest: VarId, func: &str, args: &[Operand]) -> bool {
        let mut changed = false;
        if matches!(last_segment(func), "round" | "fabs") && self.floats.insert(dest) {
            changed = true;
        }
        if is_float_conversion(func) {
            if self.float_from.insert(dest, func.to_string()).is_none() {
                changed = true;
            }
            if self.floats.insert(dest) {
                changed = true;
            }
        }
        changed |= self.propagate_call_value(dest, args);
        changed
    }

    fn step_virtual_call(
        &mut self,
        ir: &FunctionIR,
        dest: VarId,
        method: &str,
        receiver: &Operand,
        args: &[Operand],
    ) -> bool {
        let mut changed = false;
        if matches!(method, "round" | "floor" | "ceil" | "trunc") && self.floats.insert(dest) {
            changed = true;
        }
        let path = receiver_call_path(ir, receiver, method);
        if is_float_conversion(&path) {
            if self.float_from.insert(dest, path).is_none() {
                changed = true;
            }
            if self.floats.insert(dest) {
                changed = true;
            }
        }
        // `parseFloat(x).toFixed(2)` style chains keep the conversion origin
        // through simple method calls that only wrap the receiver.
        if matches!(
            method,
            "unwrap" | "expect" | "clone" | "to_owned" | "as_ref"
        ) && let Operand::Var(r) = receiver
            && let Some(origin) = self.float_from.get(r).cloned()
            && self.float_from.insert(dest, origin).is_none()
        {
            changed = true;
        }
        if self.propagate_call_value(dest, std::iter::once(receiver).chain(args)) {
            changed = true;
        }
        changed
    }

    /// A call result carries money-ness/currency when a receiver or argument
    /// does (e.g. `Math.round(total / parts)` or `amount.abs()`).
    fn propagate_call_value<'a>(
        &mut self,
        dest: VarId,
        operands: impl IntoIterator<Item = &'a Operand>,
    ) -> bool {
        let operands: Vec<&Operand> = operands.into_iter().collect();
        let monetary = operands.iter().any(|o| self.operand_monetary(o));
        let currency = merge_currencies(
            operands
                .iter()
                .map(|o| self.operand_currency(o))
                .collect::<Vec<_>>()
                .iter()
                .map(|c| c.as_deref()),
        );
        let mut changed = false;
        if monetary && self.monetary.insert(dest) {
            changed = true;
        }
        if let Some(code) = currency
            && !self.currencies.contains_key(&dest)
        {
            self.currencies.insert(dest, code);
            changed = true;
        }
        changed
    }

    fn operand_monetary(&self, operand: &Operand) -> bool {
        matches!(operand, Operand::Var(v) if self.monetary.contains(v))
    }

    fn operand_currency(&self, operand: &Operand) -> Option<String> {
        match operand {
            Operand::Var(v) => self.currencies.get(v).cloned(),
            _ => None,
        }
    }
}

fn merge_currencies<'a>(currencies: impl IntoIterator<Item = Option<&'a str>>) -> Option<String> {
    let mut chosen: Option<&str> = None;
    for code in currencies.into_iter().flatten() {
        match chosen {
            None => chosen = Some(code),
            Some(existing) if existing == code => {}
            Some(_) => return None,
        }
    }
    chosen.map(str::to_string)
}

fn arithmetic_op(op: &str) -> bool {
    matches!(op, "*" | "/" | "+" | "-" | "concat" | "%" | "**" | "//")
}
