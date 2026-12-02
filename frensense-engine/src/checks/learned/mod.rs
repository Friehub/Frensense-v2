// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Apply corpus-verified checks from the fact table.
//!
//! The mechanism is call matching over the IR; the conclusions are supplied
//! by learned facts.

use super::CheckerFinding;
use crate::analysis::taint::facts::FactTable;
use crate::ir::function::{FunctionIR, Instruction, Operand};

/// Last-segment names of every call in the function (one pass).
pub(crate) fn call_segments(ir: &FunctionIR) -> Vec<String> {
    let mut segs = Vec::new();
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            match instr {
                Instruction::CallStatic { func, .. } => {
                    segs.push(super::last_segment(func).to_string());
                }
                Instruction::CallVirtual { method, .. } => {
                    segs.push(super::last_segment(method).to_string());
                }
                _ => {}
            }
        }
    }
    segs
}

/// True when `var` (or its def chain) is compared against a literal
/// with one of `ops` in this function, inline range enforcement
/// (`if (d < 0 || d > MAX) …`). Walks one BinaryOp hop up from `var`
/// and one down (comparisons may be written in either order).
pub(crate) fn has_range_check(
    ir: &FunctionIR,
    var: crate::ir::function::VarId,
    ops: &[String],
) -> bool {
    let involved = |lhs: &Operand, rhs: &Operand| {
        matches!(lhs, Operand::Var(v) if *v == var) || matches!(rhs, Operand::Var(v) if *v == var)
    };
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            if let Instruction::BinaryOp { op, lhs, rhs, .. } = instr
                && ops.contains(op)
                && involved(lhs, rhs)
            {
                let other = match (lhs, rhs) {
                    (Operand::Var(v), r) if *v == var => r,
                    (l, Operand::Var(v)) if *v == var => l,
                    _ => continue,
                };
                if matches!(
                    other,
                    Operand::StringLiteral(_) | Operand::IntLiteral(_) | Operand::FloatLiteral(_)
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Check whether `var` is guarded by a range check at `block`.
/// First evaluates concrete intervals via `ValueInfo::range_at(block, var)`.
/// If an interval exists, verifies that it satisfies the bounds implied by `ops`.
/// If no interval exists (e.g. non-integer or complex unmodeled flow), falls
/// back to syntactic presence `has_range_check`.
pub(crate) fn is_range_guarded(
    ir: &FunctionIR,
    var: crate::ir::function::VarId,
    ops: &[String],
    block: crate::ir::function::BlockId,
    val_info: &crate::analysis::value::ValueInfo,
) -> bool {
    if let Some((lo, hi)) = val_info.range_at(block, var) {
        let requires_upper = ops.iter().any(|op| op == "<" || op == "<=");
        let requires_lower = ops.iter().any(|op| op == ">" || op == ">=");
        let satisfies_upper = !requires_upper || hi < i64::MAX;
        let satisfies_lower = !requires_lower || lo > i64::MIN;
        if satisfies_upper && satisfies_lower && (requires_upper || requires_lower) {
            return true;
        }
        return false;
    }
    has_range_check(ir, var, ops)
}

/// Apply every learned check to one function.
pub(super) fn check(ir: &FunctionIR, facts: &FactTable) -> Vec<CheckerFinding> {
    if facts.learned_checks.is_empty() {
        return Vec::new();
    }
    let segs = call_segments(ir);
    let val_info = crate::analysis::value::analyze(ir);
    let mut findings = Vec::new();
    for (&bid, block) in &ir.blocks {
        for instr in &block.instructions {
            let (callee, args) = match instr {
                Instruction::CallStatic { func, args, .. } => (func, args),
                Instruction::CallVirtual {
                    method: func, args, ..
                } => (func, args),
                _ => continue,
            };
            let last = super::last_segment(callee);
            for (fact, provenance) in facts.learned_checks_for(last) {
                if let Some(guard) = &fact.unless_guard {
                    let gseg = super::last_segment(guard);
                    if segs.iter().any(|s| s == gseg) {
                        continue;
                    }
                }
                if let Some(ops) = &fact.unless_range_check {
                    let guarded = args.iter().any(|a| match a {
                        Operand::Var(v) => is_range_guarded(ir, *v, ops, bid, &val_info),
                        _ => false,
                    });
                    if guarded {
                        continue;
                    }
                }
                // Name what fired and what enforcement was missing, not just
                // the fact that a policy did: the report reads this as the
                // observation (#243).
                let mut params = vec![
                    ("finding_kind", "policy".to_string()),
                    ("policy_call", callee.clone()),
                ];
                if let Some(guard) = &fact.unless_guard {
                    params.push((
                        "policy_unmet",
                        format!("`{guard}` does not run before the call"),
                    ));
                } else if let Some(ops) = &fact.unless_range_check {
                    params.push((
                        "policy_unmet",
                        format!(
                            "no comparison against a literal bound ({}) guards the arguments",
                            ops.join(" ")
                        ),
                    ));
                }
                findings.push(CheckerFinding {
                    function: ir.name.clone(),
                    rule: fact.rule.clone(),
                    message: fact.message.clone(),
                    params,
                    span: ir.instr_span(instr),
                    severity: fact.severity.clone(),
                    provenance,
                });
            }
        }
    }
    findings
}
