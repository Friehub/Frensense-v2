// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Module bindings a single-file component's template can read, including the
//! values assigned inside the script's functions.
//!
//! A template is lowered after the script body in the module's own scope, so
//! `{@html html}` links to whatever `html` held there. A component usually
//! declares the binding empty and fills it later - an event handler, a `$:`
//! reactive label, a `fetch` callback:
//!
//! ```ignore
//! let html = ''
//! function load() { html = req.query.q }
//! ```
//!
//! The declaration alone links the write to `''`, and the assignment lives in
//! `load`'s IR, so the tainted value never reaches the template. Reporting
//! every assignment to a module-scope `let`/`var` as a template binding
//! appends it after the script body (the engine's binding channel), so the
//! write reads the assigned value. This is a may-analysis: any assignment can
//! be the one in effect when the template renders, which is the conservative
//! direction for a false-negative fix.
//!
//! `const` is excluded: it cannot be reassigned, and its initializer already
//! links in the declaration.

use tree_sitter::Node;

use crate::spec::TemplateBinding;

/// Module-scope bindings assigned anywhere in the component, last write per
/// name in source order.
///
/// `blanked` is the component after the spec's preprocessing: markup is
/// whitespace and the script bodies sit at the module root, with the original
/// file's byte offsets. An empty result means the template has nothing to
/// gain - every value it reads is already a declaration.
#[must_use]
pub(super) fn assigned_bindings(
    blanked: &str,
    language: &tree_sitter::Language,
) -> Vec<TemplateBinding> {
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(language).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(blanked, None) else {
        return Vec::new();
    };
    let root = tree.root_node();
    let declared = mutable_module_bindings(root, blanked);
    if declared.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<TemplateBinding> = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "assignment_expression" {
            if let Some(binding) = assignment_value(node, blanked, &declared) {
                found.push(binding);
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    found.sort_by_key(|(_, (start, _))| *start);
    let mut latest: Vec<TemplateBinding> = Vec::new();
    for (name, span) in found {
        match latest.iter_mut().find(|(existing, _)| *existing == name) {
            Some((_, existing)) => *existing = span,
            None => latest.push((name, span)),
        }
    }
    latest
}

/// The value assigned to a declared module binding, when `node` is such an
/// assignment.
fn assignment_value(node: Node<'_>, source: &str, declared: &[String]) -> Option<TemplateBinding> {
    let left = node.child_by_field_name("left")?;
    if left.kind() != "identifier" {
        return None;
    }
    let name = source.get(left.start_byte()..left.end_byte())?;
    if !declared.iter().any(|declared| declared == name) {
        return None;
    }
    let right = node.child_by_field_name("right")?;
    if right.end_byte() <= right.start_byte() {
        return None;
    }
    Some((name.to_string(), (right.start_byte(), right.end_byte())))
}

/// Names a root-level `let` or `var` declares.
fn mutable_module_bindings(root: Node<'_>, source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut cursor = root.walk();
    for declaration in root.named_children(&mut cursor) {
        let mutable = match declaration.kind() {
            "lexical_declaration" => declaration
                .child(0)
                .is_some_and(|keyword| keyword.kind() == "let"),
            "variable_declaration" => true,
            _ => false,
        };
        if !mutable {
            continue;
        }
        let mut declarator_cursor = declaration.walk();
        for declarator in declaration.named_children(&mut declarator_cursor) {
            if declarator.kind() != "variable_declarator" {
                continue;
            }
            let Some(name) = declarator.child_by_field_name("name") else {
                continue;
            };
            if name.kind() != "identifier" {
                continue;
            }
            if let Some(text) = source.get(name.start_byte()..name.end_byte()) {
                names.push(text.to_string());
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    const SVELTE: &str = "<script lang=\"ts\">\n  let html = ''\n  let other = 1\n  const fixed = 'x'\n  function load() {\n    html = req.query.q\n    other = 2\n    other = 3\n  }\n  $: html2 = html\n</script>\n{@html html}\n";

    fn language() -> tree_sitter::Language {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    }

    fn bindings(source: &str) -> Vec<TemplateBinding> {
        let blanked = super::super::sfc::blank_scripts(source);
        assigned_bindings(&blanked, &language())
    }

    #[test]
    fn a_module_binding_assigned_in_a_function_is_reported() {
        let found = bindings(SVELTE);
        let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["html", "other"], "{found:?}");
        assert_eq!(&SVELTE[found[0].1 .0..found[0].1 .1], "req.query.q");
    }

    #[test]
    fn the_last_assignment_of_a_name_wins() {
        let found = bindings(SVELTE);
        let other = found
            .iter()
            .find(|(name, _)| name == "other")
            .expect("other reported");
        assert_eq!(&SVELTE[other.1 .0..other.1 .1], "3");
    }

    #[test]
    fn a_const_binding_and_a_function_local_are_not_reported() {
        let src = "<script>\n  const fixed = 'x'\n  function load() {\n    let local = source\n    local = source2\n  }\n</script>\n";
        assert!(bindings(src).is_empty());
    }
}
