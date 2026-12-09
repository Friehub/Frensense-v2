// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Small text helpers split out of `spec.rs` to keep that module readable.

use super::*;

// ── Helper: extract the last segment of a dotted call ────────────────────────

/// `"fmt.Sprintf"` → `"Sprintf"`, `"exec"` → `"exec"`.
#[inline]
pub fn call_last_segment(call: &str) -> &str {
    call.rsplit('.').next().unwrap_or(call)
}

// ── Helper: node text ─────────────────────────────────────────────────────────

/// Extract the UTF-8 text for a node from the source slice.
#[inline]
pub fn node_text<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    source.get(node.start_byte()..node.end_byte()).unwrap_or("")
}
