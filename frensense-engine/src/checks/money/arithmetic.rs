// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Arithmetic rules for monetary values: mixing currencies, integer division
//! of money, rounded allocation, and fractional truncation.

use super::kinds::ValueKinds;
use super::names::{
    currency_code, is_integer_type, is_minor_unit_name, is_rounding_call, is_truncating_call,
    is_unit_scale_literal, operand_name,
};
use super::{CURRENCY_MIXING_RULE, INTEGER_DIVISION_RULE, ROUNDING_DRIFT_RULE, TRUNCATION_RULE};
use crate::analysis::forward::predicates::receiver_call_path;
use crate::analysis::taint::facts::Provenance;
use crate::checks::{CheckerFinding, last_segment};
use crate::ir::function::{FunctionIR, Instruction, Operand, VarId};

type Push<'a> = &'a mut dyn FnMut(CheckerFinding);

/// Run the monetary arithmetic rules over one function.
pub(super) fn run(ir: &FunctionIR, kinds: &ValueKinds) -> Vec<CheckerFinding> {
    let mut findings = Vec::new();
    let mut seen: rustc_hash::FxHashSet<(String, usize)> = rustc_hash::FxHashSet::default();
    let mut push = |f: CheckerFinding| {
        let key = (f.rule.clone(), f.span.map(|s| s.0).unwrap_or(usize::MAX));
        if seen.insert(key) {
            findings.push(f);
        }
    };

    for block in ir.blocks.values() {
        for ins in &block.instructions {
            match ins {
                Instruction::BinaryOp { dest, op, lhs, rhs } => {
                    check_currency_mixing(ir, kinds, *dest, op, lhs, rhs, &mut push);
                    check_integer_division(ir, kinds, *dest, op, lhs, rhs, &mut push);
                }
                Instruction::CallStatic {
                    dest, func, args, ..
                } => {
                    if let Some(value) = args.first() {
                        check_call(
                            ir,
                            kinds,
                            func,
                            value,
                            ir.instr_span(ins)
                                .or_else(|| dest.and_then(|d| ir.var_span(d))),
                            &mut push,
                        );
                    }
                }
                Instruction::CallVirtual {
                    dest,
                    method,
                    receiver,
                    args,
                    ..
                } => {
                    let path = receiver_call_path(ir, receiver, method);
                    let value = virtual_call_value(ir, method, receiver, args);
                    let span = ir
                        .instr_span(ins)
                        .or_else(|| operand_span(ir, value))
                        .or_else(|| dest.and_then(|d| ir.var_span(d)));
                    check_call(ir, kinds, &path, value, span, &mut push);
                }
                Instruction::Cast {
                    dest,
                    src,
                    target_type,
                } if is_integer_type(target_type)
                    && operand_monetary(kinds, src)
                    && !is_integer_operand(ir, src, 0) =>
                {
                    push(truncation_finding(
                        ir,
                        src,
                        target_type,
                        ir.var_span(*dest).or_else(|| operand_span(ir, src)),
                    ));
                }
                _ => {}
            }
        }
    }
    findings
}

fn check_currency_mixing(
    ir: &FunctionIR,
    kinds: &ValueKinds,
    dest: VarId,
    op: &str,
    lhs: &Operand,
    rhs: &Operand,
    push: Push<'_>,
) {
    if !matches!(
        op,
        "+" | "-"
            | "*"
            | "/"
            | "%"
            | "//"
            | "**"
            | "concat"
            | "=="
            | "!="
            | "==="
            | "!=="
            | "<"
            | ">"
            | "<="
            | ">="
    ) {
        return;
    }
    let left_currency = operand_currency(ir, kinds, lhs);
    let right_currency = operand_currency(ir, kinds, rhs);
    let (Some(left_currency), Some(right_currency)) = (left_currency, right_currency) else {
        return;
    };
    if left_currency == right_currency {
        return;
    }
    push(CheckerFinding {
        function: ir.name.clone(),
        rule: CURRENCY_MIXING_RULE.to_string(),
        message: String::new(),
        params: vec![
            (
                "left",
                operand_name(ir, lhs).unwrap_or_else(|| "money".to_string()),
            ),
            ("op", display_op(op).to_string()),
            (
                "right",
                operand_name(ir, rhs).unwrap_or_else(|| "money".to_string()),
            ),
            ("left_currency", left_currency.to_ascii_uppercase()),
            ("right_currency", right_currency.to_ascii_uppercase()),
        ],
        span: binary_span(ir, dest, lhs, rhs),
        severity: String::new(),
        provenance: Provenance::Spec,
    });
}

fn check_integer_division(
    ir: &FunctionIR,
    kinds: &ValueKinds,
    dest: VarId,
    op: &str,
    lhs: &Operand,
    rhs: &Operand,
    push: Push<'_>,
) {
    let floor_division = op == "//";
    let typed_integer_division = op == "/"
        && !matches!(ir.language.as_str(), "python" | "typescript" | "javascript")
        && is_integer_operand(ir, lhs, 0)
        && is_integer_operand(ir, rhs, 0);
    if !(floor_division || typed_integer_division) {
        return;
    }
    if !(operand_monetary(kinds, lhs) || operand_monetary(kinds, rhs)) {
        return;
    }
    if is_unit_scale_literal(lhs) || is_unit_scale_literal(rhs) {
        return;
    }
    push(CheckerFinding {
        function: ir.name.clone(),
        rule: INTEGER_DIVISION_RULE.to_string(),
        message: String::new(),
        params: vec![
            (
                "left",
                operand_name(ir, lhs).unwrap_or_else(|| "money".to_string()),
            ),
            ("op", op.to_string()),
            (
                "right",
                operand_name(ir, rhs).unwrap_or_else(|| "value".to_string()),
            ),
        ],
        span: binary_span(ir, dest, lhs, rhs),
        severity: String::new(),
        provenance: Provenance::Spec,
    });
}

fn check_call(
    ir: &FunctionIR,
    kinds: &ValueKinds,
    path: &str,
    value: &Operand,
    span: Option<(usize, usize)>,
    push: Push<'_>,
) {
    let rounding = is_rounding_call(path);
    let truncating = is_truncating_call(path);
    if !(rounding || truncating) {
        return;
    }
    let division = if rounding {
        monetary_division_label(ir, kinds, value, 0)
    } else {
        None
    };
    if let Some(label) = division.clone() {
        push(call_finding(
            ir,
            ROUNDING_DRIFT_RULE,
            path,
            Some(label),
            value,
            span,
        ));
    }
    // A truncating call already reported as a rounded division is the same
    // defect, so report it once under the more specific rule.
    if truncating
        && division.is_none()
        && operand_monetary(kinds, value)
        && !is_integer_operand(ir, value, 0)
    {
        push(call_finding(ir, TRUNCATION_RULE, path, None, value, span));
    }
}

fn call_finding(
    ir: &FunctionIR,
    rule: &str,
    path: &str,
    value_label: Option<String>,
    value: &Operand,
    span: Option<(usize, usize)>,
) -> CheckerFinding {
    CheckerFinding {
        function: ir.name.clone(),
        rule: rule.to_string(),
        message: String::new(),
        params: vec![
            (
                "value",
                value_label
                    .or_else(|| operand_name(ir, value))
                    .unwrap_or_else(|| "money".to_string()),
            ),
            ("mechanism", last_segment(path).to_string()),
        ],
        span,
        severity: String::new(),
        provenance: Provenance::Spec,
    }
}

fn truncation_finding(
    ir: &FunctionIR,
    src: &Operand,
    target_type: &str,
    span: Option<(usize, usize)>,
) -> CheckerFinding {
    CheckerFinding {
        function: ir.name.clone(),
        rule: TRUNCATION_RULE.to_string(),
        message: String::new(),
        params: vec![
            (
                "value",
                operand_name(ir, src).unwrap_or_else(|| "money".to_string()),
            ),
            ("mechanism", target_type.to_string()),
        ],
        span,
        severity: String::new(),
        provenance: Provenance::Spec,
    }
}

fn virtual_call_value<'a>(
    ir: &FunctionIR,
    method: &str,
    receiver: &'a Operand,
    args: &'a [Operand],
) -> &'a Operand {
    let method_lower = method.to_ascii_lowercase();
    let receiver_name = operand_name(ir, receiver)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let module_call = matches!(
        receiver_name.as_str(),
        "math" | "mathf" | "f64" | "f32" | "double" | "float" | "stdlib" | "numpy" | "np"
    );
    if module_call
        && matches!(
            method_lower.as_str(),
            "round" | "floor" | "ceil" | "ceiling" | "trunc" | "truncate"
        )
        && let Some(first) = args.first()
    {
        first
    } else {
        receiver
    }
}

fn monetary_division_label(
    ir: &FunctionIR,
    kinds: &ValueKinds,
    operand: &Operand,
    depth: usize,
) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let Operand::Var(var) = operand else {
        return None;
    };
    let ins = ir.def_instruction(*var)?;
    match ins {
        Instruction::Assign { src, .. }
        | Instruction::Cast { src, .. }
        | Instruction::UnaryOp { src, .. } => monetary_division_label(ir, kinds, src, depth + 1),
        Instruction::BinaryOp { op, lhs, rhs, .. } => {
            if matches!(op.as_str(), "/" | "//")
                && operand_monetary(kinds, lhs)
                && !is_unit_scale_literal(rhs)
            {
                let mut label = operand_name(ir, lhs).unwrap_or_else(|| "money".to_string());
                label.push(' ');
                label.push_str(if op == "//" { "//" } else { "/" });
                label.push(' ');
                label.push_str(&operand_name(ir, rhs).unwrap_or_else(|| "value".to_string()));
                return Some(label);
            }
            if arithmetic_op(op) {
                return monetary_division_label(ir, kinds, lhs, depth + 1)
                    .or_else(|| monetary_division_label(ir, kinds, rhs, depth + 1));
            }
            None
        }
        _ => None,
    }
}

fn is_integer_operand(ir: &FunctionIR, operand: &Operand, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match operand {
        Operand::IntLiteral(_) => true,
        Operand::Var(var) => {
            if let Some(meta) = ir.var_metadata.get(var) {
                if meta.type_name.as_deref().is_some_and(is_integer_type) {
                    return true;
                }
                if meta.source_name.as_deref().is_some_and(is_minor_unit_name) {
                    return true;
                }
            }
            let Some(ins) = ir.def_instruction(*var) else {
                return false;
            };
            match ins {
                Instruction::Assign { src, .. } | Instruction::UnaryOp { src, .. } => {
                    is_integer_operand(ir, src, depth + 1)
                }
                Instruction::Cast { target_type, .. } => is_integer_type(target_type),
                Instruction::CallStatic { func, .. } => is_integer_type(last_segment(func)),
                Instruction::BinaryOp { op, lhs, rhs, .. } => {
                    let integer_result_op = op == "//"
                        || (op == "/"
                            && !matches!(
                                ir.language.as_str(),
                                "python" | "typescript" | "javascript"
                            ));
                    integer_result_op
                        && is_integer_operand(ir, lhs, depth + 1)
                        && is_integer_operand(ir, rhs, depth + 1)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn operand_monetary(kinds: &ValueKinds, operand: &Operand) -> bool {
    matches!(operand, Operand::Var(var) if kinds.monetary.contains(var))
}

fn operand_currency(ir: &FunctionIR, kinds: &ValueKinds, operand: &Operand) -> Option<String> {
    let Operand::Var(var) = operand else {
        return None;
    };
    kinds.currencies.get(var).cloned().or_else(|| {
        ir.var_metadata
            .get(var)
            .and_then(|m| m.source_name.as_deref())
            .and_then(currency_code)
    })
}

fn arithmetic_op(op: &str) -> bool {
    matches!(op, "*" | "/" | "+" | "-" | "concat" | "%" | "**" | "//")
}

/// Lowering records `+` as `concat`; report the operator the source wrote.
fn display_op(op: &str) -> &str {
    if op == "concat" { "+" } else { op }
}

fn operand_span(ir: &FunctionIR, operand: &Operand) -> Option<(usize, usize)> {
    match operand {
        Operand::Var(var) => ir.var_span(*var),
        _ => None,
    }
}

fn binary_span(
    ir: &FunctionIR,
    dest: VarId,
    lhs: &Operand,
    rhs: &Operand,
) -> Option<(usize, usize)> {
    ir.var_span(dest)
        .or_else(|| operand_span(ir, lhs))
        .or_else(|| operand_span(ir, rhs))
}
