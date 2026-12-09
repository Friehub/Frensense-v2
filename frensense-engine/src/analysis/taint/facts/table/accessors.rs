// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Methods split out of `table.rs` to keep that module readable.

use super::*;

impl FactTable {
    /// Does the string literal `s` compare as the language's null pointer?
    pub(crate) fn is_null_token(&self, s: &str) -> bool {
        self.null_tokens.contains(s)
    }
    /// Is `last` a read accessor of a trusted session store
    /// (`authenticatedUsers.get(...)`)? Receiver-aware callers combine
    /// this with [`Self::session_roots`] via [`Self::is_session_path`].
    pub(crate) fn is_session_accessor(&self, last: &str) -> bool {
        self.session_accessors.contains(last)
    }
    /// Is `name` a formal parameter that receives the implicit receiver
    /// (`self`, `this`)?
    pub(crate) fn is_receiver_param(&self, name: &str) -> bool {
        self.receiver_params.contains(name)
    }
    /// Source patterns to merge into the scan's `TaintConfig`: the union of
    /// spec-derived names and bundle-learned ones. The engine matches both
    /// by full name and, for dotted entries, by last segment.
    pub fn source_patterns(&self) -> impl Iterator<Item = &str> {
        self.learned_sources.iter().map(|s| s.as_str())
    }
}
