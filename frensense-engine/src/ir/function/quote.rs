// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `function.rs` to keep that module readable.

use super::*;

/// Strips one pair of matching `'`, `"` or `` ` `` quotes from a string
/// literal's source text, after trimming. Unmatched or lone quotes are left as is.
pub(crate) fn strip_quotes(lit: &str) -> &str {
    let lit = lit.trim();
    let bytes = lit.as_bytes();
    if let (Some(&first), Some(&last)) = (bytes.first(), bytes.last())
        && bytes.len() >= 2
        && matches!(first, b'\'' | b'"' | b'`')
        && first == last
    {
        return &lit[1..bytes.len() - 1];
    }
    lit
}
