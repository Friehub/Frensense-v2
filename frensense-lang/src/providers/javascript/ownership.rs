// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Which class or object owns a method's body.
//!
//! The call graph can dispatch `recv.get(..)` only when it knows that a
//! particular program function IS `get` on `recv`'s class or object. Lowering
//! names a method by its bare member name (`get`), which erases that
//! relationship: the call site then has nothing to match the receiver against
//! and the callee's body never receives the caller's arguments (the NodeGoat
//! DAO shape). This module recovers the relationship from the AST at lowering
//! time, for the shapes real code writes a method in:
//!
//! * `class Dao { get() {} }`                     → (`Dao`, `get`)
//! * `class Dao { get = () => {} }`               → (`Dao`, `get`)
//! * `function Dao() { this.get = () => {} }`     → (`Dao`, `get`)
//! * `Dao.prototype.get = function () {}`         → (`Dao`, `get`)
//! * `const dao = { get() {} }`                   → (`dao`, `get`)
//! * `const dao = { get: (u) => {} }`             → (`dao`, `get`)
//! * `function mk() { return { get() {} } }`      → (`mk`, `get`)
//!
//! The owner is a *name in the program*, never a guess: it must be the class
//! name or the binding the object is assigned to, and a call site resolves
//! through it only when that name is the receiver's own root (or the name of
//! the constructor/factory that produced the receiver).

use tree_sitter::Node;

fn text(node: Node, source: &str) -> Option<String> {
    source.get(node.start_byte()..node.end_byte()).map(str::to_string)
}

/// A class property whose value is the function node (`get = (u) => {}`,
/// `get: function () {}`), as spelled by the JS and TS grammars.
fn is_class_property(kind: &str) -> bool {
    matches!(
        kind,
        "field_definition" | "public_field_definition" | "property_definition"
    )
}

fn is_class_node(kind: &str) -> bool {
    matches!(
        kind,
        "class_body" | "class_declaration" | "abstract_class_declaration" | "class"
    )
}

/// The name of the class that lexically contains `node`.
fn enclosing_class(node: Node, source: &str) -> Option<String> {
    let mut cur = Some(node);
    while let Some(n) = cur {
        if is_class_node(n.kind()) {
            let class = if n.kind() == "class_body" { n.parent()? } else { n };
            if let Some(name) = class.child_by_field_name("name") {
                return text(name, source);
            }
        }
        cur = n.parent();
    }
    None
}

/// The name of the function that lexically contains `node`: a declaration's
/// own name, or the binding an anonymous function value was assigned to.
fn enclosing_function_name(node: Node, source: &str) -> Option<String> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        match n.kind() {
            "function_declaration" | "generator_function_declaration" => {
                return n.child_by_field_name("name").and_then(|x| text(x, source));
            }
            "function_expression" | "arrow_function" | "generator_function" => {
                let parent = n.parent()?;
                if parent.kind() == "variable_declarator" {
                    return parent.child_by_field_name("name").and_then(|x| text(x, source));
                }
                if parent.kind() == "assignment_expression" {
                    return parent
                        .child_by_field_name("left")
                        .and_then(|x| text(x, source));
                }
                return None;
            }
            _ => cur = n.parent(),
        }
    }
    None
}

/// The binding an object literal is assigned to, or the factory that returns
/// it: `const dao = {…}`, `dao = {…}`, `return {…}` inside `mk`.
fn object_owner(object: Node, source: &str) -> Option<String> {
    let parent = object.parent()?;
    match parent.kind() {
        "variable_declarator" | "lexical_declarator" => {
            parent.child_by_field_name("name").and_then(|n| text(n, source))
        }
        "assignment_expression" => parent
            .child_by_field_name("left")
            .and_then(|n| text(n, source)),
        // A factory returning the object: the function's name owns its
        // members, so `const d = mk(); d.get(..)` resolves through `mk`.
        "return_statement" => enclosing_function_name(parent, source),
        _ => None,
    }
}

/// `this.get = fn`, `Dao.prototype.get = fn`, `Dao.get = fn`.
fn assignment_owner(assign: Node, source: &str) -> Option<(String, String)> {
    let lhs = assign.child_by_field_name("left")?;
    if lhs.kind() != "member_expression" {
        return None;
    }
    let object = lhs.child_by_field_name("object")?;
    let member = lhs.child_by_field_name("property").and_then(|p| text(p, source))?;
    if object.kind() == "this" {
        let owner = enclosing_class(assign, source)
            .or_else(|| enclosing_function_name(assign, source))?;
        return Some((owner, member));
    }
    if object.kind() == "member_expression" {
        // `Dao.prototype.get` - the prototype names the class.
        let is_prototype = object
            .child_by_field_name("property")
            .and_then(|p| text(p, source))
            .is_some_and(|p| p == "prototype");
        if is_prototype {
            let owner = object.child_by_field_name("object").and_then(|o| text(o, source))?;
            return Some((owner, member));
        }
    }
    // `Dao.get = fn` (a static assigned after the class) or `dao.get = fn`.
    if matches!(object.kind(), "identifier" | "type_identifier") {
        return text(object, source).map(|owner| (owner, member));
    }
    None
}

/// The (`owner`, `member`) pair for the function `fn_node` defines, if any.
pub(super) fn member_ownership(fn_node: Node, source: &str) -> Option<(String, String)> {
    let parent = fn_node.parent()?;
    // `this.get = () => {}`, `Dao.prototype.get = function () {}`.
    if parent.kind() == "assignment_expression"
        && parent.child_by_field_name("right") == Some(fn_node)
    {
        return assignment_owner(parent, source);
    }
    // `class Dao { get = (u) => {} }`.
    if is_class_property(parent.kind()) && parent.child_by_field_name("value") == Some(fn_node) {
        let member = parent
            .child_by_field_name("property")
            .or_else(|| parent.child_by_field_name("name"))
            .and_then(|n| text(n, source))?;
        return Some((enclosing_class(parent, source)?, member));
    }
    // A method definition or an object-literal member, with its container.
    let (member_node, container) = if fn_node.kind() == "method_definition" {
        (fn_node.child_by_field_name("name")?, fn_node.parent()?)
    } else if parent.kind() == "pair" {
        (parent.child_by_field_name("key")?, parent.parent()?)
    } else {
        return None;
    };
    let member = text(member_node, source)?;
    let owner = match container.kind() {
        "class_body" => enclosing_class(container, source)?,
        "object" => object_owner(container, source)?,
        _ => return None,
    };
    Some((owner, member))
}
