// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
//! Python [`LanguageSpec`] implementation.
//!
//! Key differences from JS/TS that broke the engine before this crate:
//! - Functions are `function_definition` / `async_function_definition`, not
//!   `function_declaration`. Both were silently skipped everywhere.
//! - Calls are `call` nodes, not `call_expression`.
//! - Member access is `attribute`, not `member_expression`.
//! - Assignments are `assignment`, not `variable_declarator`.
//! - `import_from_statement` (`from flask import Flask`) was never parsed.
//! - Route handlers are identified by decorators (`@app.route`), not param names.
//! - Python `with open(path) as f:` is a file-system sink that needs special handling.
//! - f-strings (`f"SELECT {user_input}"`) propagate taint through interpolation nodes.

use tree_sitter::Node;

use crate::spec::{
    call_last_segment, node_text, walk_preorder, Export, Import, ItemKind, LanguageSpec,
    ModuleItem, NodeRole, PackageCategory, TaintOrigin, Visibility,
};

// ── AST classification ────────────────────────────────────────────────────────

fn classify_python(kind: &str) -> NodeRole {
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
        "return_statement" => NodeRole::Return,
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
        | "lambda_parameters"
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

// ── Context manager sink detection ───────────────────────────────────────────

/// For `with open(path, mode) as f:`, extracts the path argument text
/// so the engine can check if it's tainted.
///
/// Returns `Some(path_text)` when the context manager is a file open call.
fn python_context_manager_call<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    if node.kind() != "with_statement" {
        return None;
    }

    // with_statement > with_clause > with_item > value (the expression)
    for i in 0..node.named_child_count() {
        let clause = node.named_child(i)?;
        for j in 0..clause.named_child_count() {
            let item = clause.named_child(j)?;
            if let Some(value) = item.child_by_field_name("value") {
                // Is it a call to `open`, `io.open`, `gzip.open`, etc.?
                if value.kind() == "call" {
                    if let Some(func) = value.child_by_field_name("function") {
                        let name = node_text(func, source);
                        let last = call_last_segment(name);
                        if matches!(last, "open" | "fopen" | "fdopen" | "gzip.open" | "bz2.open") {
                            // Return the first argument (the path)
                            if let Some(args) = value.child_by_field_name("arguments") {
                                if let Some(first_arg) = args.named_child(0) {
                                    return Some(node_text(first_arg, source));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

// ── Import extraction ─────────────────────────────────────────────────────────

/// The `name`/`alias` pair of an `aliased_import` (`import x as y`,
/// `from m import x as y`).
///
/// Returns `(bound, imported)`: the local name is the written alias, or the
/// imported name itself when no alias is given. Python spells the same node in
/// both import forms, so the pair is read in one place.
fn python_aliased_names<'s>(child: Node<'_>, source: &'s str) -> (&'s str, &'s str) {
    let name = child
        .child_by_field_name("name")
        .map(|n| node_text(n, source))
        .unwrap_or("");
    let alias = child
        .child_by_field_name("alias")
        .map(|n| node_text(n, source))
        .unwrap_or(name);
    (alias, name)
}

fn extract_python_imports(root: Node<'_>, source: &str) -> Vec<Import> {
    let mut imports = Vec::new();
    walk_preorder(root, |node| {
        match node.kind() {
            // `import flask`
            // `import sqlalchemy as sa`
            "import_statement" => {
                for i in 0..node.named_child_count() {
                    if let Some(child) = node.named_child(i) {
                        match child.kind() {
                            "dotted_name" => {
                                let pkg = node_text(child, source);
                                let local = pkg.split('.').next().unwrap_or(pkg);
                                imports.push(Import {
                                    local_name: local.to_owned(),
                                    package: pkg.to_owned(),
                                    symbol: None,
                                });
                            }
                            "aliased_import" => {
                                // `import sqlalchemy as sa`
                                let (bound, imported) = python_aliased_names(child, source);
                                imports.push(Import {
                                    local_name: bound.to_owned(),
                                    package: imported.to_owned(),
                                    symbol: None,
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }

            // `from flask import Flask, request`
            // `from flask import Flask as F`
            // `from sqlalchemy.orm import Session`
            "import_from_statement" => {
                let module_name = node
                    .child_by_field_name("module_name")
                    .map(|n| node_text(n, source))
                    .unwrap_or("")
                    .to_owned();

                for i in 0..node.named_child_count() {
                    if let Some(child) = node.named_child(i) {
                        match child.kind() {
                            "dotted_name" | "identifier" => {
                                let sym = node_text(child, source);
                                if sym != module_name.as_str() {
                                    imports.push(Import {
                                        local_name: sym.to_owned(),
                                        package: module_name.clone(),
                                        symbol: Some(sym.to_owned()),
                                    });
                                }
                            }
                            "aliased_import" => {
                                let (bound, imported) = python_aliased_names(child, source);
                                imports.push(Import {
                                    local_name: bound.to_owned(),
                                    package: module_name.clone(),
                                    symbol: Some(imported.to_owned()),
                                });
                            }
                            "wildcard_import" => {
                                // `from flask import *` - bind the module itself
                                imports.push(Import {
                                    local_name: module_name
                                        .split('.')
                                        .next()
                                        .unwrap_or(&module_name)
                                        .to_owned(),
                                    package: module_name.clone(),
                                    symbol: None,
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    });

    imports
}

// ── Package catalogue ─────────────────────────────────────────────────────────

fn python_package_category(pkg: &str) -> Option<PackageCategory> {
    // Match the top-level package name (before any `.`)
    let base = pkg.split('.').next().unwrap_or(pkg);
    match base {
        // ── HTTP frameworks ───────────────────────────────────────────────
        "flask" | "django" | "fastapi" | "aiohttp" | "tornado" | "starlette" | "sanic"
        | "falcon" | "bottle" | "pyramid" | "cherrypy" | "uvicorn" | "litestar" | "blacksheep"
        | "robyn" => Some(PackageCategory::HttpFramework),

        // ── SQL databases ─────────────────────────────────────────────────
        "sqlalchemy" | "psycopg2" | "psycopg" | "pymysql" | "sqlite3" | "pymssql" | "cx_Oracle"
        | "aiomysql" | "asyncpg" | "databases" | "tortoise" | "peewee" | "pony" => {
            Some(PackageCategory::SqlDatabase)
        }

        // ── NoSQL ─────────────────────────────────────────────────────────
        "pymongo" | "motor" | "redis" | "aioredis" | "elasticsearch" | "cassandra" | "couchdb" => {
            Some(PackageCategory::NoSqlDatabase)
        }

        // ── Command execution ─────────────────────────────────────────────
        "subprocess" | "os" | "shlex" | "pty" | "popen2" | "commands" | "plumbum" | "sh" => {
            Some(PackageCategory::CommandExecution)
        }

        // ── File system ───────────────────────────────────────────────────
        "pathlib" | "shutil" | "glob" | "tempfile" | "io" | "fileinput" | "zipfile" | "tarfile" => {
            Some(PackageCategory::FileSystem)
        }

        // ── HTTP clients (SSRF) ───────────────────────────────────────────
        "requests" | "httpx" | "urllib" | "urllib3" | "httplib2" | "pycurl" | "grequests" => {
            Some(PackageCategory::HttpClient)
        }

        // ── Template engines (SSTI) ───────────────────────────────────────
        "jinja2" | "mako" | "chameleon" | "genshi" => Some(PackageCategory::TemplateEngine), // also framework

        // ── Unsafe deserialization ────────────────────────────────────────
        "pickle" | "cPickle" | "shelve" | "marshal" | "yaml" | "PyYAML" | "jsonpickle" | "dill" => {
            Some(PackageCategory::Deserialization)
        }

        // ── Crypto ───────────────────────────────────────────────────────
        "cryptography" | "Crypto" | "nacl" | "hashlib" | "hmac" | "secrets" => {
            Some(PackageCategory::Crypto)
        }

        // ── Testing ───────────────────────────────────────────────────────
        "pytest" | "unittest" | "nose" | "hypothesis" => Some(PackageCategory::Testing),

        _ => None,
    }
}

// ── Param taint ───────────────────────────────────────────────────────────────

fn python_classify_param(name: Option<&str>, ann: Option<&str>) -> Option<TaintOrigin> {
    // FastAPI: parameter type is a Pydantic model or an explicit annotation
    // like `request: Request`. The type annotation is the key signal.
    if let Some(a) = ann {
        let base = a.split('[').next().unwrap_or(a).trim();
        if matches!(base, "Request" | "HTTPRequest" | "HttpRequest") {
            return Some(TaintOrigin::UserInput);
        }
        // FastAPI dependencies annotated with `Query(...)`, `Path(...)`, `Body(...)`
        // These appear in function signatures as `param: str = Query(...)`.
        // We can't distinguish from annotation alone; handled by propagators.
    }

    // Flask / Django: `request` is always a global taint source - no param needed.
    // FastAPI: named params from URL path / query are taint sources by framework convention.
    match name? {
        "request" | "req" => Some(TaintOrigin::UserInput),
        _ => None,
    }
}

// ── Tree-sitter queries ───────────────────────────────────────────────────────

const PYTHON_SYMBOL_QUERY: &str = r#"
    (function_definition name: (identifier) @name)
    (async_function_definition name: (identifier) @name)
    (class_definition name: (identifier) @name)
"#;

// Covers both top-level functions and class methods.
const PYTHON_CALL_QUERY: &str = r#"
    (function_definition name: (identifier) @caller
        body: (block
            (expression_statement
                (call function: (identifier) @call))))

    (function_definition name: (identifier) @caller
        body: (block
            (expression_statement
                (call function:
                    (attribute attribute: (identifier) @call)))))

    (class_definition body: (block
        (function_definition name: (identifier) @caller
            body: (block
                (expression_statement
                    (call function: (identifier) @call))))))

    (class_definition body: (block
        (function_definition name: (identifier) @caller
            body: (block
                (expression_statement
                    (call function:
                        (attribute attribute: (identifier) @call)))))))

    (async_function_definition name: (identifier) @caller
        body: (block
            (expression_statement
                (call function: (identifier) @call))))

    (async_function_definition name: (identifier) @caller
        body: (block
            (expression_statement
                (call function:
                    (attribute attribute: (identifier) @call)))))
"#;

// ── PythonSpec ────────────────────────────────────────────────────────────────

/// The name of the class that lexically contains `node`.
fn enclosing_class_name(node: Node, source: &str) -> Option<String> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if n.kind() == "class_definition" {
            return n
                .child_by_field_name("name")
                .map(|x| node_text(x, source).to_string());
        }
        cur = n.parent();
    }
    None
}

/// The name of the function that lexically contains `node`.
fn enclosing_function_name(node: Node, source: &str) -> Option<String> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if matches!(n.kind(), "function_definition" | "async_function_definition") {
            return n
                .child_by_field_name("name")
                .map(|x| node_text(x, source).to_string());
        }
        cur = n.parent();
    }
    None
}

/// The class or object that owns the member `fn_node` defines: a method of a
/// `class_definition`, or a `self.<name> = lambda …` attribute.
fn python_member_ownership(fn_node: Node, source: &str) -> Option<(String, String)> {
    // `self.get = lambda u: …` inside a class method.
    let owner_assignment = fn_node.parent().filter(|parent| {
        parent.kind() == "assignment" && parent.child_by_field_name("right") == Some(fn_node)
    });
    if let Some(parent) = owner_assignment {
        let left = parent.child_by_field_name("left")?;
        if left.kind() != "attribute" {
            return None;
        }
        let member = left
            .child_by_field_name("attribute")
            .map(|n| node_text(n, source).to_string())?;
        let owner = enclosing_class_name(parent, source)
            .or_else(|| enclosing_function_name(parent, source))?;
        return Some((owner, member));
    }
    if !matches!(fn_node.kind(), "function_definition" | "async_function_definition") {
        return None;
    }
    let member = fn_node
        .child_by_field_name("name")
        .map(|n| node_text(n, source).to_string())?;
    let owner = enclosing_class_name(fn_node, source)?;
    Some((owner, member))
}

/// [`LanguageSpec`] for Python (`.py`, `.pyi`, `.pyw`).
///
/// Covers the grammar's `call`/`attribute` node spellings, its annotated,
/// defaulted and splat parameters, `with … as` context managers and the
/// statement form of `match`.
#[derive(Debug)]
pub struct PythonSpec;

impl LanguageSpec for PythonSpec {
    fn name(&self) -> &'static str {
        "python"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["py", "pyi", "pyw"]
    }

    fn tree_sitter_language(&self) -> tree_sitter::Language {
        #[cfg(feature = "python")]
        return tree_sitter_python::LANGUAGE.into();
        #[cfg(not(feature = "python"))]
        panic!("frensense-lang: 'python' feature not enabled");
    }

    fn classify(&self, kind: &str) -> NodeRole {
        classify_python(kind)
    }

    fn member_ownership(&self, fn_node: Node, source: &str) -> Option<(String, String)> {
        python_member_ownership(fn_node, source)
    }

    /// A Python method declares its receiver as an ordinary first parameter
    /// (`self`, `cls`), so a call's arguments start at slot 1. A
    /// `@staticmethod` has no receiver at all: its first parameter is the
    /// caller's first argument.
    fn declares_receiver_param(&self, fn_node: Node, source: &str) -> bool {
        // Only a class-level `def` has a receiver. A lambda or function value
        // assigned to an attribute (`self.get = lambda u: …`) takes only its
        // own parameters, even though a method of the class owns it.
        if !matches!(
            fn_node.kind(),
            "function_definition" | "async_function_definition"
        ) {
            return false;
        }
        let mut cur = fn_node.parent();
        while let Some(node) = cur {
            match node.kind() {
                "decorated_definition" => {
                    let mut c = node.walk();
                    let has_static = node
                        .children(&mut c)
                        .filter(|n| n.kind() == "decorator")
                        .any(|d| node_text(d, source).contains("staticmethod"));
                    if has_static {
                        return false;
                    }
                }
                "block" => {}
                "class_definition" => return true,
                _ => return false,
            }
            cur = node.parent();
        }
        false
    }

    // tree-sitter-python: `attribute` nodes hold the property name in a plain
    // `identifier` child. The default JS heuristic misclassifies it as a
    // computed index, turning `cursor.execute(...)` into CallPointer and
    // losing the sink name.
    fn is_property_kind(&self, kind: &str) -> bool {
        kind == "identifier"
    }

    fn is_declaration_assignment(&self, kind: &str) -> bool {
        matches!(kind, "subscript" | "attribute")
    }

    fn is_function_value(&self, kind: &str) -> bool {
        kind == "lambda"
    }

    fn is_match_statement(&self, kind: &str) -> bool {
        kind == "match_statement"
    }

    fn is_match_guard(&self, kind: &str) -> bool {
        kind == "if_clause"
    }

    /// Python `with open(path) as f:` - extracts the path argument.
    fn context_manager_call<'s>(&self, node: Node<'_>, source: &'s str) -> Option<&'s str> {
        python_context_manager_call(node, source)
    }

    fn wrap_region(&self, code: &str) -> String {
        // Python requires indentation inside function bodies
        let indented: String = code.lines().map(|l| format!("    {}\n", l)).collect();
        format!("def _region():\n{}", indented)
    }

    fn import_node_kinds(&self) -> &'static [&'static str] {
        &["import_statement", "import_from_statement"]
    }

    fn extract_imports<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<Import> {
        extract_python_imports(root, source)
    }

    fn extract_exports<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<Export> {
        ModuleItem::public_exports(python_module_items(root, source))
    }

    fn extract_module_items<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<ModuleItem> {
        python_module_items(root, source)
    }

    fn symbol_query(&self) -> Option<&'static str> {
        Some(PYTHON_SYMBOL_QUERY)
    }
    fn call_query(&self) -> Option<&'static str> {
        Some(PYTHON_CALL_QUERY)
    }

    fn package_category(&self, pkg: &str) -> Option<PackageCategory> {
        python_package_category(pkg)
    }

    fn classify_param_taint(
        &self,
        name: Option<&str>,
        type_annotation: Option<&str>,
    ) -> Option<TaintOrigin> {
        python_classify_param(name, type_annotation)
    }

    fn is_http_route_decorator(&self, name: &str) -> bool {
        // Matches the decorator name regardless of which framework uses it
        matches!(
            name,
            "route" | "get" | "post" | "put" | "delete" | "patch" | "options" | "head"
            // Django
            | "login_required" | "require_http_methods" | "require_GET" | "require_POST"
            // FastAPI
            | "router" | "api_route"
        )
    }

    fn ternary_cond_index(&self) -> usize {
        // Python: `then if cond else else_arm` - the condition is the
        // middle named child, unlike JS/C where it comes first.
        1
    }

    /// Python `for_statement` has named fields `left` (the loop variable
    /// pattern) and `right` (the iterable expression).
    ///
    /// `for item in request.args.get("p"):` lowers `right` as a call whose
    /// return value is the sequence iterated over. Without emitting IR for the
    /// right child the iterable's taint never reaches the loop variable, and
    /// any read from the list (or any use of `item`) appears clean.
    fn for_loop_iterable<'t>(
        &self,
        node: tree_sitter::Node<'t>,
    ) -> Option<(tree_sitter::Node<'t>, tree_sitter::Node<'t>)> {
        if node.kind() != "for_statement" {
            return None;
        }
        let binding = node.child_by_field_name("left")?;
        let iterable = node.child_by_field_name("right")?;
        Some((binding, iterable))
    }
}

// ── Module surface ────────────────────────────────────────────────────────────

/// Every top-level declaration in the module.
///
/// Python has no export keyword: a module's surface is `__all__` when the
/// module defines one, and the leading-underscore convention otherwise. Both
/// are read here, so a module that curates `__all__` reports exactly that
/// list - a name kept out of it is private no matter how it is spelled.
fn python_module_items(root: Node<'_>, source: &str) -> Vec<ModuleItem> {
    let curated = python_dunder_all(root, source);
    let mut items = Vec::new();
    for i in 0..root.named_child_count() {
        let Some(child) = root.named_child(i) else {
            continue;
        };
        // `@decorator` wraps the real definition; the name lives inside it.
        let node = if child.kind() == "decorated_definition" {
            child.child_by_field_name("definition").unwrap_or(child)
        } else {
            child
        };
        let Some((name, kind)) = python_declared_name(node, source) else {
            continue;
        };
        let visibility = match &curated {
            Some(names) => {
                if names.iter().any(|n| *n == name) {
                    Visibility::Public
                } else {
                    Visibility::Private
                }
            }
            None => {
                if name.starts_with('_') {
                    Visibility::Private
                } else {
                    Visibility::Public
                }
            }
        };
        items.push(ModuleItem {
            name,
            kind,
            visibility,
        });
    }
    items
}

/// The name and declaration kind of one top-level statement.
fn python_declared_name(node: Node<'_>, source: &str) -> Option<(String, ItemKind)> {
    let kind = match node.kind() {
        "function_definition" | "async_function_definition" => ItemKind::Function,
        "class_definition" => ItemKind::Class,
        // `NAME = value` binds a module-level name; SCREAMING_CASE is the
        // constant convention, anything else is an ordinary variable.
        "assignment" | "augmented_assignment" => {
            let target = node.child_by_field_name("left")?;
            if target.kind() != "identifier" {
                return None;
            }
            let name = node_text(target, source);
            if name == "__all__" {
                return None;
            }
            let kind = if is_constant_name(name) {
                ItemKind::Constant
            } else {
                ItemKind::Variable
            };
            return Some((name.to_owned(), kind));
        }
        "expression_statement" => {
            let mut found = None;
            for i in 0..node.named_child_count() {
                if let Some(child) = node.named_child(i) {
                    if let Some(decl) = python_declared_name(child, source) {
                        found = Some(decl);
                        break;
                    }
                }
            }
            return found;
        }
        _ => return None,
    };
    let name = node.child_by_field_name("name")?;
    Some((node_text(name, source).to_owned(), kind))
}

/// SCREAMING_CASE (at least one letter, no lowercase letters).
fn is_constant_name(name: &str) -> bool {
    let mut saw_letter = false;
    for c in name.chars() {
        if c.is_alphabetic() {
            saw_letter = true;
            if c.is_lowercase() {
                return false;
            }
        }
    }
    saw_letter
}

/// The names a module's `__all__` lists, when it has one.
///
/// `__all__ = [...]` and `__all__ += [...]` both count; the list accumulates
/// across statements so a split definition stays one surface.
fn python_dunder_all(root: Node<'_>, source: &str) -> Option<Vec<String>> {
    let mut names: Option<Vec<String>> = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        for i in 0..node.named_child_count() {
            if let Some(child) = node.named_child(i) {
                stack.push(child);
            }
        }
        if !matches!(node.kind(), "assignment" | "augmented_assignment") {
            continue;
        }
        let target = node.child_by_field_name("left");
        if target.map(|t| node_text(t, source)) != Some("__all__") {
            continue;
        }
        let Some(value) = node.child_by_field_name("right") else {
            continue;
        };
        let listed = names.get_or_insert_with(Vec::new);
        collect_python_strings(value, source, listed);
    }
    names
}

fn collect_python_strings(node: Node<'_>, source: &str, out: &mut Vec<String>) {
    if node.kind() == "string" {
        let raw = node_text(node, source);
        out.push(raw.trim_matches(['"', '\'']).to_owned());
        return;
    }
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            collect_python_strings(child, source, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Python `match` dispatches on one subject and executes exactly one
    /// arm. Classifying it as a plain branch made the whole case block the
    /// branch consequence, so every arm executed unconditionally.
    #[test]
    fn python_match_statement_is_a_match() {
        assert!(
            matches!(PythonSpec.classify("match_statement"), NodeRole::Match),
            "match_statement must classify as Match"
        );
        assert!(matches!(
            PythonSpec.classify("if_statement"),
            NodeRole::Branch
        ));
        assert!(matches!(
            PythonSpec.classify("conditional_expression"),
            NodeRole::Conditional
        ));
    }
}
