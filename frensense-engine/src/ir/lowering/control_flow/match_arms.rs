// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Methods split out of `control_flow.rs` to keep that module readable.

use super::*;

impl<'a> LoweringContext<'a> {
    pub(super) fn bind_match_pattern(&mut self, pat: Node, scrutinee_op: &Operand) {
        let kind = pat.kind();
        match kind {
            kind if self.spec.is_binding_pattern(kind) => {
                let name = self.source[pat.start_byte()..pat.end_byte()]
                    .trim()
                    .to_string();
                if !name.is_empty()
                    && name != "_"
                    && !name.chars().next().is_some_and(|c| c.is_uppercase())
                {
                    let var = self.ir.new_var(VarMetadata {
                        source_name: Some(name.clone()),
                        type_name: None,
                        byte_range: Some((pat.start_byte(), pat.end_byte())),
                        is_memory_state: false,
                        object_keys: Vec::new(),
                        declared: true,
                    });
                    self.env.last_mut().unwrap().insert(name, var);
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::Assign {
                            dest: var,
                            src: scrutinee_op.clone(),
                        },
                    );
                }
            }
            kind if self.spec.is_structured_pattern(kind) => {
                let type_node = pat.child_by_field_name("type");
                let mut c = pat.walk();
                for child in pat.children(&mut c) {
                    if child.is_named() && Some(child) != type_node {
                        self.bind_match_pattern(child, scrutinee_op);
                    }
                }
            }
            _ => {
                let mut c = pat.walk();
                for child in pat.children(&mut c) {
                    if child.is_named() {
                        self.bind_match_pattern(child, scrutinee_op);
                    }
                }
            }
        }
    }
}
