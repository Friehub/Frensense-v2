// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `c_lang.rs` to keep that module readable.

use super::*;

pub(super) fn c_is_function_declarator(node: Node<'_>) -> bool {
    match node.kind() {
        "function_declarator" => true,
        "pointer_declarator" | "init_declarator" | "parenthesized_declarator" => node
            .child_by_field_name("declarator")
            .is_some_and(c_is_function_declarator),
        _ => false,
    }
}
