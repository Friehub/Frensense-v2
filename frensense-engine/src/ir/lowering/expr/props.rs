// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Methods split out of `expr.rs` to keep that module readable.

use super::*;

impl<'a> LoweringContext<'a> {
    /// The field name a member access reads: the property's source text with
    /// one matching quote pair removed, so `obj['a']` reads the same field the
    /// object literal wrote for key `a` (#95).
    pub(super) fn property_text(&self, prop_node: Node) -> String {
        strip_quotes(&self.source[prop_node.start_byte()..prop_node.end_byte()]).to_string()
    }
}
