// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Shared vocabulary matching for authentication guards and credential routes.

use super::FactTable;

impl FactTable {
    /// Does `path` (a call path or dotted principal path) name an auth guard
    /// per `auth_guard_hints`? A hint ending in `()` also matches the bare
    /// path, so `auth` matches `auth()` while `author` does not.
    pub(crate) fn auth_guard_path_matches(&self, path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        let lower = path.to_ascii_lowercase();
        let with_call = format!("{lower}()");
        self.auth_guard_hints.iter().any(|h| {
            !h.is_empty() && (lower.contains(h.as_str()) || with_call.contains(h.as_str()))
        })
    }

    /// Does `path` name credential/login context (`credential_context_hints`)?
    pub(crate) fn credential_context_matches(&self, path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        let lower = path.to_ascii_lowercase();
        self.credential_context_hints
            .iter()
            .any(|h| !h.is_empty() && lower.contains(h.as_str()))
    }
}
