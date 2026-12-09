// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Methods split out of `expr.rs` to keep that module readable.

use super::*;

impl<'a> LoweringContext<'a> {
    /// Fold an interpolated string into a `concat` `BinaryOp` chain when it
    /// genuinely mixes literal text with at least one non-literal part.
    ///
    /// Returns `None` for a plain literal (no interpolation) or a single-part
    /// expression, leaving the caller's original single-value behaviour intact.
    pub(super) fn try_fold_interpolated_string(&mut self, node: Node) -> Option<Operand> {
        let mut cursor = node.walk();
        let children: Vec<Node> = node
            .children(&mut cursor)
            .filter(|c| c.is_named())
            .collect();

        let mut parts: Vec<Operand> = Vec::new();
        let mut has_interp = false;
        let mut has_literal = false;
        for child in &children {
            let kind = child.kind();
            if self.spec.is_comment(kind) {
                continue;
            }
            // A literal text fragment (JS `string_fragment`, or any node the
            // spec flags as an untainted template fragment).
            let is_literal_frag = kind == "string_fragment"
                || kind == "string_content"
                || self.is_template_fragment(kind);
            if is_literal_frag {
                let text = &self.source[child.start_byte()..child.end_byte()];
                if !text.is_empty() {
                    parts.push(Operand::StringLiteral(text.to_string()));
                    has_literal = true;
                }
            } else if let Some(op) = self.visit_node(*child) {
                parts.push(op);
                has_interp = true;
            }
        }

        // Only fold a true interpolation (literal text AND a dynamic part).
        // A single dynamic part with no literal prefix keeps the old
        // pass-through so behaviour is unchanged for `\`${id}\`` and friends.
        if !(has_interp && has_literal) || parts.len() < 2 {
            return None;
        }

        // Left-associative fold: ((p0 + p1) + p2) ...
        let mut it = parts.into_iter();
        let mut acc = it.next().unwrap();
        for rhs in it {
            let dest = self.new_temp(node);
            self.ir.push_instruction(
                self.current_block,
                Instruction::BinaryOp {
                    dest,
                    op: "concat".to_string(),
                    lhs: acc,
                    rhs,
                },
            );
            acc = Operand::Var(dest);
        }
        Some(acc)
    }
}
