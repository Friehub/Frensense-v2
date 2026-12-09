// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The small rule specs, split out of `kinds.rs`.

use super::*;

impl WeakPrimitiveRule {
    /// Whether `other` names the same rule: same rule id and the same call
    /// coverage.
    ///
    /// Identity deliberately excludes severity, message, and
    /// `requires_credential_context`: those are the conclusion a later seed
    /// (a consumer bundle) may want to override. Two facts with the same
    /// identity replace each other; two with different calls are distinct
    /// rules and both fire.
    #[must_use]
    pub(crate) fn same_identity(&self, other: &Self) -> bool {
        self.rule_id == other.rule_id
            && self.selector_calls == other.selector_calls
            && self.bare_calls == other.bare_calls
    }
}
