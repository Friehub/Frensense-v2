// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! tree-sitter-python node kind to [`NodeRole`]. Split out of `python.rs` so the
//! spec keeps its trait methods visible.

use crate::spec::NodeRole;

pub(super) fn classify_python(kind: &str) -> NodeRole {
    match kind {
        // ── Functions ────────────────────────────────────────────────────
        // Both were missing from the engine's hardcoded match before this crate.
        "function_definition" | "async_function_definition" => NodeRole::Function {
            is_method: false, // determined by parent (class_definition body)
            name_field: Some("name".into()),
            params_field: "parameters".into(),
            body_field: "body".into(),
        },
        // `decorated_definition` wraps a `function_definition` with decorators.
        // Fingerprint extraction must descend into it to find the real function.
        // We classify it as a Function so the walker enters it.
        "decorated_definition" => NodeRole::Function {
            is_method: false,
            name_field: None, // name is on the inner function_definition
            params_field: "parameters".into(),
            body_field: "body".into(),
        },
        // `{"k": v}` / `[a, b]` / `(a, b)` / `{a, b}`: structural literals whose
        // shape is visible, lowered to an allocation with one store per entry.
        "dictionary" | "list" | "tuple" | "set" => NodeRole::Composite,
        "lambda" => NodeRole::Function {
            is_method: false,
            name_field: None,
            params_field: "parameters".into(),
            body_field: "body".into(),
        },

        // ── Assignments ──────────────────────────────────────────────────
        // Python has no separate "declaration" concept - `x = expr` is both.
        "assignment" | "annotated_assignment" => NodeRole::Declaration {
            name_field: "left".into(),
            value_field: "right".into(),
        },
        "augmented_assignment" => NodeRole::Assignment {
            lhs_field: "left".into(),
            rhs_field: "right".into(),
        },
        // Walrus operator `:=` - e.g. `if (m := re.match(...))`
        "named_expression" => NodeRole::Declaration {
            name_field: "name".into(),
            value_field: "value".into(),
        },

        // ── Calls ────────────────────────────────────────────────────────
        // Python uses `call`, NOT `call_expression`
        "call" => NodeRole::Call {
            callee_field: "function".into(),
            args_field: "arguments".into(),
        },
        // Python member access is `attribute`, NOT `member_expression`
        "attribute" => NodeRole::MemberAccess {
            object_field: "object".into(),
            property_field: "attribute".into(),
        },
        "conditional_expression" => NodeRole::Conditional,
        "subscript" => NodeRole::MemberAccess {
            object_field: "value".into(),
            property_field: "subscript".into(),
        },

        // ── Control flow ─────────────────────────────────────────────────
        // `match_statement` is classified below as `NodeRole::Match`, next to
        // Rust's `match_expression` and Go's switch statements: it dispatches
        // on one subject and executes exactly one arm. Lowering it as a plain
        // `if` whose "consequence" was the whole case block made every arm
        // execute, so an unreachable tainted arm tainted the join.
        "if_statement" => NodeRole::Branch,
        "for_statement" | "while_statement" => NodeRole::Loop,
        // `yield p` hands `p` to the caller's loop, exactly like a return for
        // value flow: the generator's caller binds the loop variable to it.
        "return_statement" | "yield" => NodeRole::Return,
        "try_statement" => NodeRole::Try,
        // Python uses `except_clause`, NOT `catch_clause`
        "except_clause" | "except_group_clause" => NodeRole::Catch,
        "finally_clause" => NodeRole::Finally,
        "raise_statement" => NodeRole::Throw,
        "await" => NodeRole::Await,
        // `with` statement - needs special context_manager_call handling
        "with_statement" => NodeRole::ContextManager,

        // ── Structural ───────────────────────────────────────────────────
        "block" => NodeRole::Block,
        "import_statement" | "import_from_statement" => NodeRole::Import,
        "identifier" => NodeRole::Identifier,
        "string" | "integer" | "float" | "true" | "false" | "none" | "concatenated_string" => {
            NodeRole::Literal
        }

        // ── Supplementary structural roles ───────────────────────────────
        "parameters"
        | "parameter"
        | "default_parameter"
        | "typed_parameter"
        | "typed_default_parameter"
        | "positional_separator"
        | "tuple_pattern"
        | "list_pattern"
        | "dictionary_pattern"
        | "return_type" => NodeRole::Parameters,
        "argument_list" | "generator_expression" => NodeRole::Arguments,
        // Keyword arguments keep their name: `set_cookie("sid", "v",
        // secure=False)` is not the same fact as a 3rd positional `False`.
        "keyword_argument" => NodeRole::KeywordArgument {
            name_field: "name".into(),
            value_field: "value".into(),
        },
        "class_definition" => NodeRole::ClassDef,
        // `not X` is a unary operator, not a pass-through binary one: the
        // binary lowering returns its single operand unchanged, which drops
        // the negation. Guard analysis needs the polarity (`if not
        // uid.isdigit(): return` protects the OTHER branch), so keep the
        // operator as an explicit UnaryOp.
        "binary_operator" | "comparison_operator" | "boolean_operator" => NodeRole::BinaryOp,
        "unary_operator" | "not_operator" => NodeRole::UnaryOp,
        "match_statement" => NodeRole::Match,
        "async_block" => NodeRole::AsyncBlock,

        _ => NodeRole::Other,
    }
}
