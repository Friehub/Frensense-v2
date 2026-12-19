// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Monetary precision checks: money stored or computed in binary floating
//! point, and exact equality between monetary values.
//!
//! Binary `f32`/`f64`/`number` cannot represent decimal fractions exactly, so
//! monetary arithmetic accumulates drift and exact comparisons against a
//! computed total fail unpredictably. The bug is in the chosen representation
//! and comparison, not in a dataflow path, so this is a non-dataflow check.

mod arithmetic;
mod kinds;
mod names;
mod rules;

use crate::checks::CheckerFinding;
use crate::ir::function::FunctionIR;

/// Rule id: a monetary value is converted to, or declared as, binary float.
pub(crate) const STORAGE_RULE: &str = "money_float_storage";
/// Rule id: two monetary values are compared for exact equality.
pub(crate) const EQUALITY_RULE: &str = "money_float_equality";
/// Rule id: arithmetic or comparison mixes monetary values of different currencies.
pub(crate) const CURRENCY_MIXING_RULE: &str = "money_currency_mixing";
/// Rule id: integer division drops the fractional part of a monetary value.
pub(crate) const INTEGER_DIVISION_RULE: &str = "money_integer_division";
/// Rule id: a monetary division is rounded without distributing the remainder.
pub(crate) const ROUNDING_DRIFT_RULE: &str = "money_rounding_drift";
/// Rule id: a monetary value is truncated to an integer, dropping fractional units.
pub(crate) const TRUNCATION_RULE: &str = "money_truncation";

/// Run the monetary precision checks over one function.
pub(crate) fn check(ir: &FunctionIR) -> Vec<CheckerFinding> {
    let kinds = kinds::ValueKinds::analyze(ir);
    let mut findings = rules::run(ir, &kinds);
    findings.extend(arithmetic::run(ir, &kinds));
    findings
}
