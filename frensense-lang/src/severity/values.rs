// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `severity.rs` to keep that module readable.

use super::*;

/// A `,`-joined engine value list as a readable, backticked list.
pub(super) fn value_list(joined: &str) -> String {
    joined
        .split(',')
        .filter(|v| !v.is_empty())
        .map(|v| format!("`{v}`"))
        .collect::<Vec<_>>()
        .join(", ")
}
