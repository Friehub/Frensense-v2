// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Per-function value classification for the money check: which variables
//! hold monetary values, which hold binary floats, and where a float came from.

use super::names::{float_literal, is_float_conversion, is_float_type, is_money_name};
use crate::analysis::forward::predicates::receiver_call_path;
use crate::checks::last_segment;
use crate::ir::function::{FunctionIR, Instruction, Operand, VarId};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub(super) struct ValueKinds {
    pub(super) money: FxHashSet<VarId>,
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
            if let Some(name) = &meta.source_name
                && is_money_name(name)
            {
                kinds.money.insert(*v);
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
                is_money_name(field) && self.money.insert(*dest)
            }
            Instruction::BinaryOp {
                dest, op, lhs, rhs, ..
            } => self.step_binary(ir, *dest, op, lhs, rhs),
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
            Instruction::CallStatic { dest, func, .. } => {
                dest.is_some_and(|d| self.step_static_call(d, func))
            }
            Instruction::CallVirtual {
                dest,
                method,
                receiver,
                ..
            } => dest.is_some_and(|d| self.step_virtual_call(ir, d, method, receiver)),
            _ => false,
        }
    }

    fn step_copy(&mut self, dest: VarId, src: &Operand) -> bool {
        match src {
            Operand::Var(v) => self.copy_kind(dest, *v),
            other => float_literal(other).is_some() && self.floats.insert(dest),
        }
    }

    /// Propagate floatness, money-ness and float origin from `src` to `dest`.
    fn copy_kind(&mut self, dest: VarId, src: VarId) -> bool {
        let mut changed = false;
        if self.floats.contains(&src) && self.floats.insert(dest) {
            changed = true;
        }
        if self.money.contains(&src) && self.money.insert(dest) {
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
        is_float && self.floats.insert(dest)
    }

    fn step_static_call(&mut self, dest: VarId, func: &str) -> bool {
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
        changed
    }

    fn step_virtual_call(
        &mut self,
        ir: &FunctionIR,
        dest: VarId,
        method: &str,
        receiver: &Operand,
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
        changed
    }
}

fn arithmetic_op(op: &str) -> bool {
    matches!(op, "*" | "/" | "+" | "-" | "concat" | "%" | "**")
}
