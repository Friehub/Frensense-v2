// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Rule evaluation for the money check: typed float storage, float
//! conversions and float equality over one function.

use super::kinds::ValueKinds;
use super::names::{
    is_float_conversion, is_float_type, is_money_name, is_number_annotation, operand_float,
    operand_money, operand_name,
};
use super::{EQUALITY_RULE, STORAGE_RULE};
use crate::analysis::forward::predicates::receiver_call_path;
use crate::analysis::taint::facts::Provenance;
use crate::checks::{CheckerFinding, last_segment};
use crate::ir::function::{FunctionIR, Instruction, Operand, VarId};
use rustc_hash::FxHashSet;

fn find_span(ir: &FunctionIR, dest: VarId, operands: &[&Operand]) -> Option<(usize, usize)> {
    ir.var_span(dest).or_else(|| {
        operands.iter().find_map(|o| match o {
            Operand::Var(v) => ir.var_span(*v),
            _ => None,
        })
    })
}

/// Run the monetary precision checks over one function.
pub(super) fn run(ir: &FunctionIR) -> Vec<CheckerFinding> {
    let kinds = ValueKinds::analyze(ir);
    let mut findings = Vec::new();
    let mut seen: FxHashSet<(String, usize)> = FxHashSet::default();
    let mut push = |f: CheckerFinding| {
        let key = (f.rule.clone(), f.span.map(|s| s.0).unwrap_or(usize::MAX));
        if seen.insert(key) {
            findings.push(f);
        }
    };

    // Money values declared as binary floating point.
    for (v, meta) in &ir.var_metadata {
        if meta.is_memory_state {
            continue;
        }
        let (Some(name), Some(ty)) = (&meta.source_name, &meta.type_name) else {
            continue;
        };
        if !is_money_name(name) || !is_float_type(ty) {
            continue;
        }
        // JavaScript/TypeScript has one numeric type (`number`); a TS
        // annotation is not an explicit float choice, so do not report it
        // as storage. Explicit conversions and float equality still apply.
        if is_number_annotation(ty) {
            continue;
        }
        let span = meta.byte_range.or_else(|| ir.var_span(*v));
        push(CheckerFinding {
            function: ir.name.clone(),
            rule: STORAGE_RULE.to_string(),
            message: String::new(),
            params: vec![
                ("value", name.clone()),
                ("mechanism", ty.trim().trim_start_matches(':').to_string()),
            ],
            span,
            severity: String::new(),
            provenance: Provenance::Spec,
        });
    }

    for block in ir.blocks.values() {
        for ins in &block.instructions {
            match ins {
                Instruction::Assign { dest, src } => {
                    let Operand::Var(v) = src else {
                        continue;
                    };
                    let Some(origin) = kinds.float_from.get(v) else {
                        continue;
                    };
                    let Some(name) = ir
                        .var_metadata
                        .get(dest)
                        .and_then(|m| m.source_name.clone())
                    else {
                        continue;
                    };
                    if !is_money_name(&name) {
                        continue;
                    }
                    let span = ir.var_span(*dest).or_else(|| ir.var_span(*v));
                    push(CheckerFinding {
                        function: ir.name.clone(),
                        rule: STORAGE_RULE.to_string(),
                        message: String::new(),
                        params: vec![
                            ("value", name),
                            ("mechanism", last_segment(origin).to_string()),
                        ],
                        span,
                        severity: String::new(),
                        provenance: Provenance::Spec,
                    });
                }
                Instruction::CallStatic {
                    dest, func, args, ..
                } => {
                    let path = func.clone();
                    check_conversion(
                        ir,
                        &kinds,
                        dest.as_ref(),
                        &path,
                        args,
                        ir.instr_span(ins),
                        &mut push,
                    );
                }
                Instruction::CallVirtual {
                    dest,
                    method,
                    receiver,
                    args,
                    ..
                } => {
                    let path = receiver_call_path(ir, receiver, method);
                    check_conversion(
                        ir,
                        &kinds,
                        dest.as_ref(),
                        &path,
                        args,
                        ir.instr_span(ins),
                        &mut push,
                    );
                }
                Instruction::BinaryOp { dest, op, lhs, rhs }
                    if matches!(op.as_str(), "==" | "!=" | "===" | "!==") =>
                {
                    check_equality(ir, &kinds, *dest, op, lhs, rhs, &mut push);
                }
                _ => {}
            }
        }
    }

    findings
}

fn check_conversion(
    ir: &FunctionIR,
    kinds: &ValueKinds,
    dest: Option<&VarId>,
    path: &str,
    args: &[Operand],
    call_span: Option<(usize, usize)>,
    push: &mut impl FnMut(CheckerFinding),
) {
    if !is_float_conversion(path) {
        return;
    }
    let money_arg = args.iter().find_map(|a| operand_money(ir, &kinds.money, a));
    let money_assigned = dest.and_then(|d| {
        kinds.float_from.contains_key(d).then(|| {
            ir.var_metadata
                .get(d)
                .and_then(|m| m.source_name.clone())
                .filter(|n| is_money_name(n))
        })?
    });
    let Some(name) = money_arg.or(money_assigned) else {
        return;
    };
    push(CheckerFinding {
        function: ir.name.clone(),
        rule: STORAGE_RULE.to_string(),
        message: String::new(),
        params: vec![
            ("value", name),
            ("mechanism", last_segment(path).to_string()),
        ],
        span: call_span.or_else(|| dest.and_then(|d| ir.var_span(*d))),
        severity: String::new(),
        provenance: Provenance::Spec,
    });
}

fn check_equality(
    ir: &FunctionIR,
    kinds: &ValueKinds,
    dest: VarId,
    op: &str,
    lhs: &Operand,
    rhs: &Operand,
    push: &mut impl FnMut(CheckerFinding),
) {
    let l_money = operand_money(ir, &kinds.money, lhs);
    let r_money = operand_money(ir, &kinds.money, rhs);
    if l_money.is_none() && r_money.is_none() {
        return;
    }
    let l_float = operand_float(lhs, &kinds.floats, &kinds.float_from);
    let r_float = operand_float(rhs, &kinds.floats, &kinds.float_from);
    if !(l_float || r_float) {
        return;
    }
    let left = l_money
        .or_else(|| operand_name(ir, lhs))
        .unwrap_or_else(|| "value".to_string());
    let right = r_money
        .or_else(|| operand_name(ir, rhs))
        .unwrap_or_else(|| "value".to_string());
    push(CheckerFinding {
        function: ir.name.clone(),
        rule: EQUALITY_RULE.to_string(),
        message: String::new(),
        params: vec![("left", left), ("op", op.to_string()), ("right", right)],
        span: find_span(ir, dest, &[lhs, rhs]),
        severity: String::new(),
        provenance: Provenance::Spec,
    });
}
