// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The ranges, capacities and violations the overflow check reasons with.

use crate::analysis::value::ValueInfo;
use crate::checks::CheckerFinding;
use crate::checks::Provenance;
use crate::checks::memory_summary::{CapacitySpec, MemorySummaryRegistry};
use crate::graph::steensgaard::ClassId;
use crate::graph::steensgaard::Steensgaard;
use crate::ir::function::{BlockId, FunctionIR, Operand, VarId};
use rustc_hash::{FxHashMap, FxHashSet};

/// A spatial memory safety violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Violation {
    /// Memory write past allocated capacity.
    BufferOverflow,
    /// Memory read past allocated capacity.
    OutOfBoundsRead,
    /// Negative subscript index access.
    OutOfBoundsAccess,
}

/// Buffer capacity metadata tracked per points-to class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BufferInfo {
    /// Guaranteed minimum capacity in bytes/elements.
    pub capacity_lo: i64,
    /// Maximum capacity in bytes/elements.
    pub capacity_hi: i64,
    /// Allocation site byte range, if known.
    pub span: Option<(usize, usize)>,
}

/// Forward path state for tracking buffer provenance and capacities.
#[derive(Default, Clone)]
pub(super) struct PathState {
    /// Tracked buffers per points-to class.
    pub(super) buffers: FxHashMap<ClassId, BufferInfo>,
    /// Maps each variable to the specific allocation generation it holds.
    pub(super) generation: FxHashMap<VarId, ClassId>,
    /// Variables overwritten with non-allocation values.
    pub(super) dead: FxHashSet<VarId>,
}

impl PathState {
    pub(super) fn class_for(&self, pts: &Steensgaard, v: VarId) -> Option<ClassId> {
        if self.dead.contains(&v) {
            return None;
        }
        self.generation
            .get(&v)
            .copied()
            .or_else(|| pts.class_of.get(&v).copied())
    }
}

/// Evaluate an integer interval for an operand at a specific basic block.
pub(super) fn eval_range(op: &Operand, block: BlockId, val_info: &ValueInfo) -> Option<(i64, i64)> {
    match op {
        Operand::IntLiteral(k) => Some((*k, *k)),
        Operand::Var(v) => {
            if let Some((lo, hi)) = val_info.range_at(block, *v) {
                return Some((lo, hi));
            }
            if let Some(c) = val_info.const_int_at(block, *v) {
                return Some((c, c));
            }
            if let Some((lo, hi)) = val_info.range(*v) {
                return Some((lo, hi));
            }
            if let Some(c) = val_info.const_int(*v) {
                return Some((c, c));
            }
            None
        }
        _ => None,
    }
}

/// Evaluate an allocation's size in bytes/elements.
pub(super) fn eval_alloc_capacity(
    func: &str,
    args: &[Operand],
    block: BlockId,
    val_info: &ValueInfo,
    summaries: &MemorySummaryRegistry,
) -> Option<(i64, i64)> {
    // Capacity contracts come from the memory-function vocabulary in the
    // registry (the default pack seeds it per language; `get`
    // resolves full names and last segments alike).
    match summaries.return_capacity(func) {
        Some(CapacitySpec::Exact(k)) => Some((*k, *k)),
        Some(CapacitySpec::Param(p_idx)) => {
            let (lo, hi) = eval_range(args.get(*p_idx)?, block, val_info)?;
            if lo >= 0 { Some((lo, hi)) } else { None }
        }
        Some(CapacitySpec::ParamProduct(p1, p2)) => {
            let (n_lo, n_hi) = eval_range(args.get(*p1)?, block, val_info)?;
            let (sz_lo, sz_hi) = eval_range(args.get(*p2)?, block, val_info)?;
            if n_lo >= 0 && sz_lo >= 0 {
                Some((n_lo.saturating_mul(sz_lo), n_hi.saturating_mul(sz_hi)))
            } else {
                None
            }
        }
        Some(CapacitySpec::Unknown) | None => None,
    }
}

pub(super) fn operand_span(ir: &FunctionIR, op: &Operand) -> Option<(usize, usize)> {
    match op {
        Operand::Var(v) => ir.var_span(*v),
        _ => None,
    }
}

pub(super) fn format_range(lo: i64, hi: i64) -> String {
    if lo == hi {
        format!("{lo}")
    } else {
        format!("[{lo}, {hi}]")
    }
}

pub(super) fn finding(
    ir: &FunctionIR,
    violation: Violation,
    params: Vec<(&'static str, String)>,
    span: Option<(usize, usize)>,
) -> CheckerFinding {
    let rule = match violation {
        Violation::BufferOverflow => frensense_lang::rules::BUFFER_OVERFLOW,
        Violation::OutOfBoundsRead => frensense_lang::rules::OUT_OF_BOUNDS_READ,
        Violation::OutOfBoundsAccess => frensense_lang::rules::OUT_OF_BOUNDS_ACCESS,
    };
    CheckerFinding {
        function: ir.name.clone(),
        rule: rule.to_string(),
        message: String::new(),
        params,
        span,
        severity: String::new(),
        provenance: Provenance::Spec,
    }
}
