// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Queries on [`ValueInfo`]: constant and interval lookups by variable.
//!
//! Kept beside `value.rs` so that file stays under its size limit.

use crate::ir::function::{BlockId, VarId};

use super::value::{Value, ValueInfo};

impl ValueInfo {
    /// The constant value of `var`, if provably constant.
    pub fn const_int(&self, var: VarId) -> Option<i64> {
        match self.values.get(&var)? {
            Value::IntConst(n) => Some(*n),
            Value::Range(lo, hi) if lo == hi => Some(*lo),
            _ => None,
        }
    }

    /// The string constant of `var`, if provably constant.
    pub fn const_str(&self, var: VarId) -> Option<&str> {
        match self.values.get(&var)? {
            Value::StrConst(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// The boolean constant of `var`, if provably constant.
    pub fn const_bool(&self, var: VarId) -> Option<bool> {
        match self.values.get(&var)? {
            Value::BoolConst(b) => Some(*b),
            _ => None,
        }
    }

    /// The interval of `var`, if an integer with a known range.
    pub(crate) fn range(&self, var: VarId) -> Option<(i64, i64)> {
        self.values.get(&var).and_then(Value::interval)
    }

    /// The constant integer value of `var` at the entry of `block`.
    pub(crate) fn const_int_at(&self, block: BlockId, var: VarId) -> Option<i64> {
        match self.block_entry_states.get(&block)?.get(&var)? {
            Value::IntConst(n) => Some(*n),
            Value::Range(lo, hi) if lo == hi => Some(*lo),
            _ => None,
        }
    }

    /// The interval of `var` at the entry of `block`.
    pub(crate) fn range_at(&self, block: BlockId, var: VarId) -> Option<(i64, i64)> {
        self.block_entry_states
            .get(&block)?
            .get(&var)
            .and_then(Value::interval)
    }
}
