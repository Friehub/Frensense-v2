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

mod kinds;
mod names;
mod rules;

use crate::checks::CheckerFinding;
use crate::ir::function::FunctionIR;

/// Rule id: a monetary value is converted to, or declared as, binary float.
pub(crate) const STORAGE_RULE: &str = "money_float_storage";
/// Rule id: two monetary values are compared for exact equality.
pub(crate) const EQUALITY_RULE: &str = "money_float_equality";

/// Run the monetary precision checks over one function.
pub(crate) fn check(ir: &FunctionIR) -> Vec<CheckerFinding> {
    rules::run(ir)
}
