// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The values an Angular component class gives the fields its template reads.
//!
//! An external template is a separate file and an inline one is a string
//! inside the decorator, so neither can see the class's scope. This module
//! collects each field's value - an initializer, a `this.field = ...`
//! assignment in any method body, or a getter's returned expression - so the
//! template's lowering can bind the field to what the component assigned.
//!
//! The last write in source order wins, matching the value in effect when the
//! template renders. A method assignment counts because that is how a
//! component receives data after a navigation or a response; collecting it is
//! the difference between reporting a sanitizer bypass on a tainted field and
//! seeing only the field's empty initializer.
//!
//! Security vocabulary (sinks, sources, sanitizers) lives in
//! `frensense-packgen`; this file is mechanism only.

use tree_sitter::Node;

use super::angular::component_decorators;

/// The value of every field on a class that owns an `@Component` decorator:
/// `(field name, value span)`.
///
/// A template reads the component instance, not module scope, so a binding
/// like `[innerHTML]="san.bypassSecurityTrustHtml(raw)"` cannot link `raw` to
/// the class's value without this. A field's value is its initializer, any
/// `this.raw = …` assignment in a method body (the constructor included) or a
/// getter's returned expression; the last write in source order wins, as it
/// does when the component runs. A method assignment is how a component
/// usually receives data after a navigation or a response, so a template
/// reading that field must see it.
#[must_use]
pub(super) fn component_field_values(
    source: &str,
    language: &tree_sitter::Language,
) -> Vec<crate::spec::TemplateBinding> {
    let decorators = component_decorators(source.as_bytes());
    if decorators.is_empty() {
        return Vec::new();
    }
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(language).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };
    let mut classes = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "class_declaration" | "class") {
            classes.push(node);
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    classes.sort_by_key(|node| node.start_byte());
    let mut fields = Vec::new();
    for decorator in decorators {
        let class = classes
            .iter()
            .find(|class| class.start_byte() <= decorator.0 && class.end_byte() >= decorator.1)
            .or_else(|| {
                classes
                    .iter()
                    .find(|class| class.start_byte() >= decorator.1)
            });
        let Some(body) = class.and_then(|class| class.child_by_field_name("body")) else {
            continue;
        };
        let mut cursor = body.walk();
        for member in body.named_children(&mut cursor) {
            for (name, value) in member_field_values(member, source) {
                // Last assignment wins, matching runtime order.
                match fields.iter_mut().find(|(existing, _)| *existing == name) {
                    Some((_, span)) => *span = value,
                    None => fields.push((name, value)),
                }
            }
        }
    }
    fields
}

/// The field values one class member assigns or returns.
fn member_field_values(member: Node<'_>, source: &str) -> Vec<(String, (usize, usize))> {
    match member.kind() {
        "public_field_definition" | "property_declaration" => member
            .child_by_field_name("value")
            .zip(member.child_by_field_name("name"))
            .and_then(|(value, name)| {
                let name = source.get(name.start_byte()..name.end_byte())?;
                Some(vec![(
                    name.to_string(),
                    (value.start_byte(), value.end_byte()),
                )])
            })
            .unwrap_or_default(),
        "method_definition" => {
            let Some(name) = member.child_by_field_name("name") else {
                return Vec::new();
            };
            let Some(field) = source.get(name.start_byte()..name.end_byte()) else {
                return Vec::new();
            };
            let Some(body) = member.child_by_field_name("body") else {
                return Vec::new();
            };
            if field == "constructor" {
                return this_assignments(body, source);
            }
            let is_getter = source
                .get(member.start_byte()..name.start_byte())
                .is_some_and(|prefix| prefix.trim_end().ends_with("get"));
            if is_getter {
                return returned_value(body)
                    .map(|value| vec![(field.to_string(), (value.start_byte(), value.end_byte()))])
                    .unwrap_or_default();
            }
            this_assignments(body, source)
        }
        _ => Vec::new(),
    }
}

/// Every `this.field = value` assignment in a function body, in source order.
///
/// The walk is recursive: a value assigned under an `if`, in a loop or in a
/// nested callback can still be what the template renders, and this is a
/// may-analysis - a field that may hold the value counts.
fn this_assignments(body: Node<'_>, source: &str) -> Vec<(String, (usize, usize))> {
    let mut values = Vec::new();
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node.kind() == "assignment_expression" {
            if let Some(value) = this_assignment(node, source) {
                values.push(value);
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    values.sort_by_key(|(_, (start, _))| *start);
    values
}

/// The field and value of one `this.field = value` assignment.
fn this_assignment(node: Node<'_>, source: &str) -> Option<(String, (usize, usize))> {
    let left = node.child_by_field_name("left")?;
    if left.kind() != "member_expression" {
        return None;
    }
    let object = left.child_by_field_name("object")?;
    if source.get(object.start_byte()..object.end_byte()) != Some("this") {
        return None;
    }
    let property = left.child_by_field_name("property")?;
    let right = node.child_by_field_name("right")?;
    let field = source.get(property.start_byte()..property.end_byte())?;
    Some((field.to_string(), (right.start_byte(), right.end_byte())))
}

/// The expression of the first `return` inside a getter body.
fn returned_value(body: Node<'_>) -> Option<Node<'_>> {
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node.kind() == "return_statement" {
            let mut cursor = node.walk();
            return node.named_children(&mut cursor).next();
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    None
}
