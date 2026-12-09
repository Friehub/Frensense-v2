// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Methods split out of `expr.rs` to keep that module readable.

use super::*;

impl<'a> LoweringContext<'a> {
    /// The field name and lowered value of one `key: value` child of a
    /// composite literal; the name is `None` when the grammar gives the pair
    /// no static key.
    pub(super) fn composite_entry(&mut self, child: Node) -> (Option<String>, Option<Operand>) {
        let key = child.child_by_field_name("key").map(|k| {
            self.source[k.start_byte()..k.end_byte()]
                .trim_matches(|ch| ch == '"' || ch == '\'')
                .to_string()
        });
        (key, self.visit_node(child))
    }
    /// Lowers every child node in place, so nested elements and expressions
    /// keep the stores and calls they lower into.
    pub(super) fn lower_jsx_children(&mut self, node: Node) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.visit_node(child);
        }
    }
}
