// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
//! Rust [`LanguageSpec`] implementation.

use tree_sitter::Node;

use crate::spec::{
    node_text, walk_preorder, Export, Import, ItemKind, LanguageSpec, ModuleItem, NodeRole,
    PackageCategory, TaintOrigin, Visibility,
};

// ── AST classification ────────────────────────────────────────────────────────

fn classify_rust(kind: &str) -> NodeRole {
    match kind {
        // ── Functions ────────────────────────────────────────────────────
        // All function kinds in Rust use `function_item` regardless of whether
        // they appear at top level or inside an `impl` block.
        "function_item" => NodeRole::Function {
            is_method: false, // impl context determined by parent
            name_field: Some("name".into()),
            params_field: "parameters".into(),
            body_field: "body".into(),
        },
        "closure_expression" => NodeRole::Function {
            is_method: false,
            name_field: None,
            params_field: "parameters".into(),
            body_field: "body".into(),
        },

        // ── Declarations / assignments ───────────────────────────────────
        "let_declaration" => NodeRole::Declaration {
            name_field: "pattern".into(),
            value_field: "value".into(),
        },
        "assignment_expression" => NodeRole::Assignment {
            lhs_field: "left".into(),
            rhs_field: "right".into(),
        },
        "compound_assignment_expr" => NodeRole::Assignment {
            lhs_field: "left".into(),
            rhs_field: "right".into(),
        },

        // ── Calls ────────────────────────────────────────────────────────
        "call_expression" => NodeRole::Call {
            callee_field: "function".into(),
            args_field: "arguments".into(),
        },
        "method_call_expression" => NodeRole::Call {
            callee_field: "method".into(),
            args_field: "arguments".into(),
        },
        "macro_invocation" => NodeRole::Call {
            callee_field: "macro".into(),
            args_field: "token_tree".into(),
        },
        "field_expression" => NodeRole::MemberAccess {
            object_field: "value".into(),
            property_field: "field".into(),
        },

        // ── Control flow ─────────────────────────────────────────────────
        "if_expression" | "if_let_expression" => NodeRole::Branch,
        "for_expression" | "while_expression" | "while_let_expression" | "loop_expression" => {
            NodeRole::Loop
        }
        "return_expression" => NodeRole::Return,
        "try_expression" => NodeRole::ErrorPropagation, // the `?` operator
        "await_expression" => NodeRole::Await,

        // ── Structural ───────────────────────────────────────────────────
        "block" => NodeRole::Block,
        "use_declaration" => NodeRole::Import,
        "identifier" | "scoped_identifier" | "type_identifier" | "field_identifier"
        | "primitive_type" => NodeRole::Identifier,
        "string_literal" | "raw_string_literal" | "integer_literal" | "float_literal"
        | "boolean_literal" => NodeRole::Literal,

        // ── Supplementary structural roles ───────────────────────────────
        "parameters"
        | "parameter"
        | "tuple_pattern"
        | "tuple_struct_pattern"
        | "struct_pattern"
        | "slice_pattern"
        | "identifier_pattern" => NodeRole::Parameters,
        "token_tree" | "token_tree_delimited" => NodeRole::Arguments,
        "struct_item" | "enum_item" | "trait_item" | "impl_item" | "type_item" | "union_item"
        | "trait_alias" | "type_alias" => NodeRole::ClassDef,
        "binary_expression" => NodeRole::BinaryOp,
        "unary_expression" | "reference_expression" => NodeRole::UnaryOp,
        "match_expression" => NodeRole::Match,
        "unsafe_block" => NodeRole::Unsafe,
        "async_block" => NodeRole::AsyncBlock,

        _ => NodeRole::Other,
    }
}

// ── Import extraction ─────────────────────────────────────────────────────────

fn extract_rust_imports(root: Node<'_>, source: &str) -> Vec<Import> {
    let mut imports = Vec::new();
    walk_preorder(root, |node| {
        if node.kind() == "use_declaration" {
            // `use axum::Router;`
            // `use axum::{Router, extract::Json};`
            // `use sqlx::PgPool as Pool;`
            let text = node_text(node, source)
                .trim_start_matches("use ")
                .trim_end_matches(';')
                .trim();
            flatten_rust_use(text, &mut imports);
        }
    });
    imports
}

/// Recursively expand `axum::{Router, extract::Json}` into flat imports.
fn flatten_rust_use(path: &str, out: &mut Vec<Import>) {
    let path = path.trim();
    if let Some(brace_start) = path.find('{') {
        let prefix = &path[..brace_start];
        let inner = path[brace_start + 1..].trim_end_matches('}');
        for segment in split_rust_use_list(inner) {
            let full = format!("{}{}", prefix, segment.trim());
            flatten_rust_use(&full, out);
        }
    } else if let Some((pkg, local)) = path.rsplit_once(" as ") {
        let pkg_base = pkg.split("::").next().unwrap_or(pkg);
        out.push(Import {
            local_name: local.trim().to_owned(),
            package: pkg_base.to_owned(),
            symbol: Some(pkg.trim().to_owned()),
        });
    } else {
        let pkg_base = path.split("::").next().unwrap_or(path);
        let local = path.rsplit("::").next().unwrap_or(path);
        out.push(Import {
            local_name: local.to_owned(),
            package: pkg_base.to_owned(),
            symbol: Some(path.to_owned()),
        });
    }
}

fn split_rust_use_list(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in inner.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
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

// ── Module surface ────────────────────────────────────────────────────────────

/// Every top-level declaration in a Rust file, exported or not, with its
/// module-level visibility.
///
/// Visibility rules:
/// - `pub` / `pub(crate)` / `pub(super)` / `pub(in …)` reach other modules
///   and build the export surface;
/// - `pub` items that reach the crate root become `Export` entries;
/// - items inside `mod` bodies belong to the file's declaration surface with
///   their written visibility, even if the module they live in is not itself
///   `pub`.
fn rust_module_items(root: Node<'_>, source: &str) -> Vec<ModuleItem> {
    let mut items = Vec::new();
    collect_rust_module_items(root, source, &mut items);
    items
}

/// A Rust item's written visibility modifier.
///
/// `Public` marks a crate-external declaration; `Internal` marks the
/// `pub(crate)` / `pub(super)` / `pub(in …)` forms; `Private` marks the
/// module-private cases; `Unknown` is only reached when the grammar doesn't
/// say.
fn rust_visibility(node: Node<'_>, source: &str) -> Visibility {
    for i in 0..node.child_count() {
        let Some(child) = node.child(i) else {
            continue;
        };
        if child.kind() != "visibility_modifier" {
            continue;
        }
        let text = node_text(child, source).replace(' ', "");
        return if text == "pub" {
            Visibility::Public
        } else {
            Visibility::Internal
        };
    }
    Visibility::Private
}

fn rust_item_kind(kind: &str) -> Option<ItemKind> {
    Some(match kind {
        "function_item" => ItemKind::Function,
        "struct_item" | "union_item" => ItemKind::Struct,
        "enum_item" => ItemKind::Enum,
        "trait_item" => ItemKind::Trait,
        "mod_item" => ItemKind::Module,
        "const_item" | "static_item" => ItemKind::Constant,
        "type_item" | "associated_type" => ItemKind::Type,
        "macro_definition" | "macro_rules!" => ItemKind::Other,
        _ => return None,
    })
}

fn rust_module_item(node: Node<'_>, source: &str) -> Option<ModuleItem> {
    let kind = rust_item_kind(node.kind())?;
    let name = node.child_by_field_name("name")?;
    Some(ModuleItem {
        name: node_text(name, source).to_owned(),
        kind,
        visibility: rust_visibility(node, source),
    })
}

fn collect_rust_module_items(node: Node<'_>, source: &str, out: &mut Vec<ModuleItem>) {
    for i in 0..node.named_child_count() {
        let Some(child) = node.named_child(i) else {
            continue;
        };
        let Some(item) = rust_module_item(child, source) else {
            continue;
        };
        let nested = child.kind() == "mod_item";
        out.push(item);
        if nested {
            if let Some(body) = child.child_by_field_name("body") {
                collect_rust_module_items(body, source, out);
            }
        }
    }
}

/// Root-level `pub` items the crate exposes by path: the module-level export
/// surface of a `lib.rs` root.
fn root_level_items(root: Node<'_>, source: &str) -> Vec<ModuleItem> {
    let mut items = Vec::new();
    for i in 0..root.named_child_count() {
        let Some(child) = root.named_child(i) else {
            continue;
        };
        if let Some(item) = rust_module_item(child, source) {
            items.push(item);
        }
    }
    items
}

// ── Package catalogue ─────────────────────────────────────────────────────────

fn rust_package_category(pkg: &str) -> Option<PackageCategory> {
    match pkg {
        "axum" | "actix-web" | "actix_web" | "rocket" | "warp" | "tide" | "poem" | "salvo"
        | "ntex" | "viz" | "gotham" => Some(PackageCategory::HttpFramework),

        "sqlx" | "diesel" | "sea-orm" | "sea_orm" | "tokio-postgres" | "rusqlite" | "mysql"
        | "mysql_async" | "tiberius" | "quaint" => Some(PackageCategory::SqlDatabase),

        "mongodb" | "redis" | "elasticsearch" | "cassandra-cpp" => {
            Some(PackageCategory::NoSqlDatabase)
        }

        "tokio" => None, // runtime - tokio::process is a sink but tokio itself is not
        "std" => None,   // std::process::Command is generator vocabulary, not a package

        "reqwest" | "hyper" | "ureq" | "surf" | "isahc" | "attohttpc" => {
            Some(PackageCategory::HttpClient)
        }

        "tera" | "handlebars" | "askama" | "minijinja" | "liquid" => {
            Some(PackageCategory::TemplateEngine)
        }

        "serde_pickle" | "bincode" | "rmp-serde" | "ciborium" | "postcard" => {
            Some(PackageCategory::Deserialization)
        }

        "ring" | "rustls" | "openssl" | "aes" | "sha2" | "hmac" | "rand" => {
            Some(PackageCategory::Crypto)
        }

        "tokio-test" | "mockall" | "proptest" | "rstest" => Some(PackageCategory::Testing),

        _ => None,
    }
}

// ── Param taint ───────────────────────────────────────────────────────────────

fn rust_classify_param(_name: Option<&str>, ann: Option<&str>) -> Option<TaintOrigin> {
    let a = ann?.split('<').next().unwrap_or(ann?).trim();
    // The borrow marker is MEANINGFUL: `Path<P>` is axum's extractor (the
    // framework fills it from the URL), while `&Path` borrows
    // `std::path::Path` - a filesystem path a helper was handed. Dropping
    // the `&` made every helper taking `&Path` a taint source once the
    // engine started consulting this hook. Strip only a leading lifetime
    // (`&'a Path`) and `mut`, and name the borrowed request handles
    // explicitly.
    let borrowed = a.starts_with('&');
    let a = a.trim_start_matches('&').trim();
    let a = a
        .strip_prefix('\'')
        .map_or(a, |rest| match rest.find(char::is_whitespace) {
            Some(i) => rest[i..].trim(),
            None => rest,
        });
    let a = a.strip_prefix("mut").map_or(a, str::trim);
    if borrowed {
        return match a {
            // Rocket passes the request handle by reference.
            "RocketRequest" => Some(TaintOrigin::UserInput),
            _ => None,
        };
    }
    match a {
        // Axum extractors
        "Json" | "Form" | "Query" | "Path" | "Bytes" | "Multipart" | "TypedHeader"
        | "Extension" | "RawBody" | "RawQuery" | "RawPath" => Some(TaintOrigin::UserInput),
        // Actix-web extractors
        "web::Json" | "web::Form" | "web::Query" | "web::Path" | "web::Bytes" | "web::Payload"
        | "HttpRequest" => Some(TaintOrigin::UserInput),
        // Rocket
        "Form" | "Json" | "Data" => Some(TaintOrigin::UserInput),
        _ => None,
    }
}

const RUST_SYMBOL_QUERY: &str = r#"
    (function_item name: (identifier) @name)
    (struct_item   name: (type_identifier) @name)
    (enum_item     name: (type_identifier) @name)
    (trait_item    name: (type_identifier) @name)
    (impl_item     type: (type_identifier) @name)
"#;

const RUST_CALL_QUERY: &str = r#"
    (function_item name: (identifier) @caller
        body: (block
            (expression_statement
                (call_expression function: [
                    (identifier) @call
                    (scoped_identifier) @call
                ]))))
    (function_item name: (identifier) @caller
        body: (block
            (expression_statement
                (method_call_expression method: (field_identifier) @call))))
    (function_item name: (identifier) @caller
        body: (block
            (expression_statement
                (macro_invocation macro: [
                    (identifier) @call
                    (scoped_identifier) @call
                ]))))
    (function_item name: (identifier) @caller
        body: (block
            (let_declaration
                value: (call_expression function: [
                    (identifier) @call
                    (scoped_identifier) @call
                ]))))
    (function_item name: (identifier) @caller
        body: (block
            (let_declaration
                value: (method_call_expression method: (field_identifier) @call))))
"#;

// ── LanguageSpec ────────────────────────────────────────────────────────────────

/// The `impl` type a method belongs to, and the method's name.
///
/// A Rust method is an ordinary `function_item` inside an `impl_item`; its
/// lowered name is the bare method name, so this pair is the only link from
/// `d.run(..)` to the body that serves it (the Rust analogue of a class
/// method's owner).
fn rust_member_ownership(fn_node: Node, source: &str) -> Option<(String, String)> {
    if fn_node.kind() != "function_item" {
        return None;
    }
    let member = fn_node
        .child_by_field_name("name")
        .map(|n| node_text(n, source).to_string())?;
    let mut cur = fn_node.parent();
    while let Some(node) = cur {
        match node.kind() {
            "impl_item" => {
                let owner = node.child_by_field_name("type")?;
                return Some((rust_type_name(node_text(owner, source)), member));
            }
            // A trait's default body has no implementing type here; nested
            // functions and closures are not members of the `impl`.
            "trait_item" | "function_item" | "closure_expression" => return None,
            _ => cur = node.parent(),
        }
    }
    None
}

/// `Foo<T>` / `&Foo` / `a::Foo` → `Foo`: a receiver is written under the
/// type's plain name.
fn rust_type_name(text: &str) -> String {
    let t = text.trim().trim_start_matches('&').trim();
    let t = t.strip_prefix("mut ").map_or(t, str::trim);
    let t = t.split('<').next().unwrap_or(t).trim();
    t.rsplit("::").next().unwrap_or(t).trim().to_string()
}

/// [`LanguageSpec`] for Rust (`.rs`).
///
/// Covers `field_expression`/`method_call_expression` property access, the
/// `?` error-propagation operator, `self_parameter` receivers, match guards
/// and macro `token_tree` argument lists.
#[derive(Debug)]
pub struct RustSpec;

impl LanguageSpec for RustSpec {
    fn name(&self) -> &'static str {
        "rust"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["rs"]
    }

    fn tree_sitter_language(&self) -> tree_sitter::Language {
        #[cfg(feature = "rust-grammar")]
        return tree_sitter_rust::LANGUAGE.into();
        #[cfg(not(feature = "rust-grammar"))]
        panic!("frensense-lang: 'rust-grammar' feature not enabled");
    }

    fn classify(&self, kind: &str) -> NodeRole {
        classify_rust(kind)
    }

    fn is_cast(&self, kind: &str) -> bool {
        kind == "type_cast_expression"
    }

    fn is_function_value(&self, kind: &str) -> bool {
        kind == "closure_expression"
    }

    /// `&self` / `&mut self`. The receiver binds the keyword, not its text.
    fn is_self_parameter(&self, kind: &str) -> bool {
        kind == "self_parameter"
    }

    fn member_ownership(&self, fn_node: Node, source: &str) -> Option<(String, String)> {
        rust_member_ownership(fn_node, source)
    }

    /// A Rust method declares `&self` / `&mut self` as an ordinary first
    /// parameter, so a call's arguments start at slot 1. An associated
    /// function without a receiver takes its arguments from slot 0.
    fn declares_receiver_param(&self, fn_node: Node, _source: &str) -> bool {
        let Some(params) = self.function_params(fn_node) else {
            return false;
        };
        let mut cursor = params.walk();
        let has_self = params
            .children(&mut cursor)
            .any(|p| p.kind() == "self_parameter");
        has_self
    }

    fn is_match_guard(&self, kind: &str) -> bool {
        kind == "match_guard"
    }

    fn implicit_return_node<'a>(&self, _fn_node: Node<'a>, body: Node<'a>) -> Option<Node<'a>> {
        if body.kind() == "block" {
            let mut cursor = body.walk();
            let named_children: Vec<_> = body.named_children(&mut cursor).collect();
            if let Some(last) = named_children.last() {
                if !matches!(
                    last.kind(),
                    "expression_statement" | "let_declaration" | "empty_statement"
                ) {
                    return Some(*last);
                }
            }
        }
        None
    }

    // tree-sitter-rust: `field_expression` property children are
    // `field_identifier`, a named field, not a computed index.
    fn is_property_kind(&self, kind: &str) -> bool {
        kind == "field_identifier"
    }

    fn wrap_region(&self, code: &str) -> String {
        format!("fn _region() {{\n{}\n}}", code)
    }

    fn import_node_kinds(&self) -> &'static [&'static str] {
        &["use_declaration"]
    }

    fn extract_imports<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<Import> {
        extract_rust_imports(root, source)
    }

    fn extract_exports<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<Export> {
        // Only the root surface: a `pub` item nested in a `mod` body is
        // declared by this file but not exported by it.
        ModuleItem::public_exports(root_level_items(root, source))
    }

    fn extract_module_items<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<ModuleItem> {
        rust_module_items(root, source)
    }

    fn symbol_query(&self) -> Option<&'static str> {
        Some(RUST_SYMBOL_QUERY)
    }
    fn call_query(&self) -> Option<&'static str> {
        Some(RUST_CALL_QUERY)
    }

    fn package_category(&self, pkg: &str) -> Option<PackageCategory> {
        rust_package_category(pkg)
    }

    fn classify_param_taint(
        &self,
        name: Option<&str>,
        type_annotation: Option<&str>,
    ) -> Option<TaintOrigin> {
        rust_classify_param(name, type_annotation)
    }

    fn is_http_route_decorator(&self, name: &str) -> bool {
        // Rocket proc-macro attributes: `#[get("/")]`, `#[post("/")]`, etc.
        matches!(
            name,
            "get" | "post" | "put" | "delete" | "patch" | "options" | "head" | "route"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A receiver is written under the type's plain name; generics and paths
    /// are the same type to a call site.
    #[test]
    fn rust_type_names_are_plain() {
        assert_eq!(rust_type_name("Dao"), "Dao");
        assert_eq!(rust_type_name("Foo<T>"), "Foo");
        assert_eq!(rust_type_name("&mut foo::Bar"), "Bar");
    }

    /// Owned extractors are attacker input; a borrowed `&Path` is
    /// `std::path::Path`, and treating it as an axum extractor turned every
    /// filesystem helper into a taint source.
    #[test]
    fn rust_param_classifier_preserves_the_borrow_marker() {
        assert_eq!(
            rust_classify_param(Some("q"), Some("web::Query<P>")),
            Some(TaintOrigin::UserInput)
        );
        assert_eq!(
            rust_classify_param(Some("p"), Some("Path<P>")),
            Some(TaintOrigin::UserInput)
        );
        assert_eq!(rust_classify_param(Some("path"), Some("&Path")), None);
        assert_eq!(rust_classify_param(Some("path"), Some("&'a Path")), None);
        assert_eq!(
            rust_classify_param(Some("req"), Some("&RocketRequest")),
            Some(TaintOrigin::UserInput)
        );
    }
}
