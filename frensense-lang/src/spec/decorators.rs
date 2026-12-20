// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Decorator/attribute call extraction for one function definition.

use super::call_last_segment;
use super::param_bindings::{decorator_call_name, is_attribute_text};
use super::text::node_text;
use tree_sitter::Node;

/// Decorator / attribute call names applied to `node`, plus identifier
/// arguments they pass (`@UseGuards(AuthGuard)` -> `UseGuards`, `AuthGuard`).
pub(super) fn decorator_guard_calls<'a>(node: Node<'a>, source: &'a str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut visit = |n: Node<'a>| visit_decorator(n, source, &mut out);
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        visit(child);
    }
    let mut prev = node;
    while let Some(sib) = prev.prev_sibling() {
        if !is_attribute_text(node_text(sib, source)) {
            break;
        }
        visit(sib);
        prev = sib;
    }
    out
}

fn visit_decorator<'a>(node: Node<'a>, source: &'a str, out: &mut Vec<&'a str>) {
    let text = node_text(node, source);
    if !is_attribute_text(text) {
        return;
    }
    if let Some(name) = decorator_call_name(text) {
        out.push(name);
    }
    let Some(open) = text.find('(') else {
        return;
    };
    let Some(close) = text.rfind(')') else {
        return;
    };
    if close <= open {
        return;
    }
    for arg in split_top_level(&text[open + 1..close]) {
        let arg = arg.trim();
        if arg.is_empty()
            || arg.starts_with('"')
            || arg.starts_with('\'')
            || arg.starts_with('`')
            || !arg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.'))
        {
            continue;
        }
        let name = call_last_segment(arg);
        if !name.is_empty() {
            out.push(name);
        }
    }
}

/// Split decorator arguments on commas that are not nested inside brackets.
fn split_top_level(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::spec_for_ext;
    use crate::spec::LanguageSpec;

    fn parse(ext: &str, source: &str) -> (tree_sitter::Tree, &'static dyn LanguageSpec) {
        let spec = spec_for_ext(ext).expect("spec");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&spec.tree_sitter_language())
            .expect("language");
        (parser.parse(source, None).expect("parse"), spec)
    }

    fn first_fn<'a>(node: Node<'a>, spec: &dyn LanguageSpec) -> Option<Node<'a>> {
        if spec.is_function_node(node.kind()) {
            return Some(node);
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if let Some(found) = first_fn(child, spec) {
                return Some(found);
            }
        }
        None
    }

    fn fn_nodes<'a>(node: Node<'a>, spec: &dyn LanguageSpec, out: &mut Vec<Node<'a>>) {
        if spec.is_function_node(node.kind()) {
            out.push(node);
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            fn_nodes(child, spec, out);
        }
    }

    #[test]
    fn python_decorator_call_and_arguments() {
        let source = r#"
@require_auth
@require_role("admin")
def list_users():
    pass
"#;
        let (tree, spec) = parse("py", source);
        let node = first_fn(tree.root_node(), spec).expect("function");
        let calls = decorator_guard_calls(node, source);
        assert!(calls.contains(&"require_auth"), "{calls:?}");
        assert!(calls.contains(&"require_role"), "{calls:?}");
    }

    #[test]
    fn rust_attributes_attach_to_the_immediately_following_function() {
        let source = r#"
#[get("/users")]
fn list_users() {}

fn unguarded() {}
"#;
        let (tree, spec) = parse("rs", source);
        let mut nodes = Vec::new();
        fn_nodes(tree.root_node(), spec, &mut nodes);
        assert_eq!(nodes.len(), 2);
        assert!(
            decorator_guard_calls(nodes[0], source).contains(&"get"),
            "attribute on first function"
        );
        assert!(
            decorator_guard_calls(nodes[1], source).is_empty(),
            "attribute must not leak to the next function"
        );
    }

    #[test]
    fn ordinary_function_bodies_supply_no_decorator_arguments() {
        let source = r#"
function h(req, db) {
  const q = req.body.id;
  return db.zzRawExec(q);
}
"#;
        let (tree, spec) = parse("js", source);
        let node = first_fn(tree.root_node(), spec).expect("function");
        assert!(
            decorator_guard_calls(node, source).is_empty(),
            "plain function parameters and call arguments are not decorator arguments"
        );
    }

    #[test]
    fn typescript_decorator_argument_is_collected_without_leaking() {
        let source = r#"
class UsersController {
    @UseGuards(AuthGuard)
    @Get(":id")
    findOne() {}

    @Get("all")
    findAll() {}
}
"#;
        let (tree, spec) = parse("ts", source);
        let mut nodes = Vec::new();
        fn_nodes(tree.root_node(), spec, &mut nodes);
        assert_eq!(nodes.len(), 2);
        let first = decorator_guard_calls(nodes[0], source);
        assert!(first.contains(&"UseGuards"), "{first:?}");
        assert!(first.contains(&"AuthGuard"), "{first:?}");
        assert!(first.contains(&"Get"), "{first:?}");
        let second = decorator_guard_calls(nodes[1], source);
        assert!(!second.contains(&"AuthGuard"), "{second:?}");
    }
}
