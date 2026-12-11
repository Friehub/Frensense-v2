// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
//! Go [`LanguageSpec`] implementation.
//!
//! Covers:
//! - `function_declaration` (top-level) AND `method_declaration` (the one that
//!   was silently skipped everywhere before this crate)
//! - `short_var_declaration` / `assignment_statement` (not `variable_declarator`)
//! - `selector_expression` for member access (not `member_expression`)
//! - `import_declaration` with alias and grouped imports
//! - `is_error_guard` for `if err != nil { return }` detection
//! - call_query covering both functions and method receivers
//! - Complete stdlib + major framework package catalogue

use tree_sitter::Node;

use crate::spec::{
    node_text, walk_preorder, Export, Import, ItemKind, LanguageSpec, ModuleItem, NodeRole,
    PackageCategory, TaintOrigin, Visibility,
};

// ── AST classification ────────────────────────────────────────────────────────

fn classify_go(kind: &str) -> NodeRole {
    match kind {
        // ── Functions ────────────────────────────────────────────────────
        "function_declaration" => NodeRole::Function {
            is_method: false,
            name_field: Some("name".into()),
            params_field: "parameters".into(),
            body_field: "body".into(),
        },
        // This was the critical missing case - ALL Go struct methods
        "method_declaration" => NodeRole::Function {
            is_method: true,
            name_field: Some("name".into()),
            params_field: "parameters".into(),
            body_field: "body".into(),
        },
        "func_literal" => NodeRole::Function {
            is_method: false,
            name_field: None,
            params_field: "parameters".into(),
            body_field: "body".into(),
        },

        // ── Declarations / assignments ───────────────────────────────────
        // Go := operator - was missing everywhere in the engine before this crate
        "short_var_declaration" => NodeRole::Declaration {
            name_field: "left".into(),
            value_field: "right".into(),
        },
        // Go = operator (mutation of existing variable)
        "assignment_statement" => NodeRole::Assignment {
            lhs_field: "left".into(),
            rhs_field: "right".into(),
        },
        // var x type = expr  (top-level or function-scoped)
        "var_spec" => NodeRole::Declaration {
            name_field: "name".into(),
            value_field: "value".into(),
        },
        // const x = expr
        "const_spec" => NodeRole::Declaration {
            name_field: "name".into(),
            value_field: "value".into(),
        },

        // ── Calls ────────────────────────────────────────────────────────
        "call_expression" => NodeRole::Call {
            callee_field: "function".into(),
            args_field: "arguments".into(),
        },
        // pkg.Function or receiver.Method - NOT `member_expression`
        "selector_expression" => NodeRole::MemberAccess {
            object_field: "operand".into(),
            property_field: "field".into(),
        },
        // `a[0]`, `m["k"]`: the same role C and JS give `subscript_expression`.
        // Without this the lowering dropped the whole expression, so
        // `exec.Command("sh", "-c", a[0])` reached the sink with the bare index
        // and the taint in `a` never arrived.
        "index_expression" => NodeRole::MemberAccess {
            object_field: "operand".into(),
            property_field: "index".into(),
        },

        // ── Control flow ─────────────────────────────────────────────────
        // Go uses a single `for` for loops, range, and while-style
        "for_statement" => NodeRole::Loop,
        "if_statement" => NodeRole::Branch,
        // type switch and expression switch
        "expression_switch_statement" | "type_switch_statement" => NodeRole::Branch,
        "return_statement" => NodeRole::Return,
        // Go has no try/catch - but defer/recover pattern exists
        "defer_statement" => NodeRole::Await, // closest analogue
        "go_statement" => NodeRole::Await,    // goroutine launch
        // `ch <- v` writes v into the channel; a receive reads the channel
        // back, so modelling the send as a write to the channel variable keeps
        // the value flowing. Dropped before, the send vanished from the IR and
        // a channel-fed sink read clean.
        "send_statement" => NodeRole::Assignment {
            lhs_field: "channel".into(),
            rhs_field: "value".into(),
        },

        // ── Structural ───────────────────────────────────────────────────
        "block" => NodeRole::Block,
        "import_declaration" | "import_spec" => NodeRole::Import,
        "identifier" | "field_identifier" | "type_identifier" | "blank_identifier" => {
            NodeRole::Identifier
        }
        "interpreted_string_literal"
        | "raw_string_literal"
        | "int_literal"
        | "float_literal"
        | "rune_literal" => NodeRole::Literal,

        // ── Supplementary structural roles ───────────────────────────────
        "parameter_list" | "parameter_declaration" => NodeRole::Parameters,
        "argument_list" => NodeRole::Arguments,
        "type_declaration" | "type_spec" | "struct_type" | "interface_type" => NodeRole::ClassDef,
        "binary_expression" => NodeRole::BinaryOp,
        "unary_expression" => NodeRole::UnaryOp,
        "expression_switch_statement" | "type_switch_statement" => NodeRole::Match,

        _ => NodeRole::Other,
    }
}

// ── Error guard detection ─────────────────────────────────────────────────────

/// Returns `true` for `if err != nil { … }` and common variants.
///
/// This is Go's primary error-propagation pattern and must be recognised by the
/// CFG builder so it can emit exception-like edges rather than plain branches.
fn go_is_error_guard(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "if_statement" {
        return false;
    }
    let Some(cond) = node.child_by_field_name("condition") else {
        return false;
    };
    let cond_text = node_text(cond, source);
    // Matches: `err != nil`, `err == nil` (early return on success),
    // `err != nil && err != io.EOF`, custom error variable names like `dbErr`
    (cond_text.contains("err") || cond_text.contains("Err") || cond_text.contains("error"))
        && (cond_text.contains("nil")
            || cond_text.contains("!= nil")
            || cond_text.contains("== nil"))
}

// ── Import extraction ─────────────────────────────────────────────────────────

fn extract_go_imports(root: Node<'_>, source: &str) -> Vec<Import> {
    let mut imports = Vec::new();
    walk_preorder(root, |node| {
        match node.kind() {
            // import "path" or import alias "path"
            "import_spec" => {
                let path_node = node.child_by_field_name("path");
                let name_node = node.child_by_field_name("name"); // optional alias

                if let Some(path_n) = path_node {
                    let raw = node_text(path_n, source).trim_matches('"');
                    // Go package convention: local name = last path segment
                    // unless an explicit alias is given
                    let default_local = raw.rsplit('/').next().unwrap_or(raw);
                    let local = name_node
                        .map(|n| node_text(n, source))
                        .filter(|s| *s != "_" && *s != ".")
                        .unwrap_or(default_local);

                    imports.push(Import {
                        local_name: local.to_owned(),
                        package: raw.to_owned(),
                        symbol: None,
                    });
                }
            }
            _ => {}
        }
    });

    imports
}

// ── Package catalogue ─────────────────────────────────────────────────────────

fn go_package_category(pkg: &str) -> Option<PackageCategory> {
    // Exact stdlib or well-known module path match
    match pkg {
        // ── HTTP frameworks ───────────────────────────────────────────────
        "net/http"
        | "github.com/gin-gonic/gin"
        | "github.com/labstack/echo/v4"
        | "github.com/labstack/echo/v5"
        | "github.com/gofiber/fiber/v2"
        | "github.com/go-chi/chi/v5"
        | "github.com/go-chi/chi"
        | "github.com/gorilla/mux"
        | "github.com/julienschmidt/httprouter"
        | "github.com/valyala/fasthttp" => Some(PackageCategory::HttpFramework),

        // ── SQL databases ─────────────────────────────────────────────────
        "database/sql"
        | "github.com/jmoiron/sqlx"
        | "gorm.io/gorm"
        | "github.com/go-gorm/gorm"
        | "github.com/uptrace/bun"
        | "github.com/lib/pq"
        | "github.com/go-sql-driver/mysql"
        | "modernc.org/sqlite"
        | "github.com/mattn/go-sqlite3"
        | "github.com/jackc/pgx/v5"
        | "github.com/jackc/pgx/v4" => Some(PackageCategory::SqlDatabase),

        // ── NoSQL ─────────────────────────────────────────────────────────
        "go.mongodb.org/mongo-driver/mongo"
        | "github.com/go-redis/redis/v8"
        | "github.com/redis/go-redis/v9"
        | "github.com/elastic/go-elasticsearch/v8" => Some(PackageCategory::NoSqlDatabase),

        // ── Command execution ─────────────────────────────────────────────
        "os/exec" => Some(PackageCategory::CommandExecution),

        // ── File system ───────────────────────────────────────────────────
        "os" | "io" | "io/ioutil" | "path/filepath" | "path" => Some(PackageCategory::FileSystem),

        // ── HTTP clients (SSRF) ───────────────────────────────────────────
        // "net/http"              // doubles as client
        | "github.com/go-resty/resty/v2"
        | "github.com/hashicorp/go-retryablehttp" => Some(PackageCategory::HttpClient),

        // ── Template engines (SSTI) ───────────────────────────────────────
        "html/template" | "text/template" => Some(PackageCategory::TemplateEngine),

        // ── Deserialization ───────────────────────────────────────────────
        "encoding/json"  // standard, usually safe but flag unsafe use
        | "gopkg.in/yaml.v3"
        | "gopkg.in/yaml.v2"
        | "github.com/BurntSushi/toml" => Some(PackageCategory::Deserialization),

        _ => None,
    }
}

// ── Param taint ───────────────────────────────────────────────────────────────

fn go_classify_param(name: Option<&str>, ann: Option<&str>) -> Option<TaintOrigin> {
    // Type annotation: `*http.Request`, `*gin.Context`, `echo.Context`, etc.
    if let Some(a) = ann {
        let a = a.trim_start_matches('*'); // remove pointer indirection
        if a.ends_with("http.Request")
            || a.ends_with("gin.Context")
            || a.ends_with("echo.Context")
            || a.ends_with("fiber.Ctx")
            || a.ends_with("chi.Context")
            || a.ends_with(".Request")
        // covers any framework's Request type
        {
            return Some(TaintOrigin::UserInput);
        }
    }
    // Name-based fallback: Go convention uses `r` for *http.Request
    match name? {
        "r" | "req" | "c" | "ctx" | "w" => Some(TaintOrigin::UserInput),
        _ => None,
    }
}

// ── Tree-sitter queries ───────────────────────────────────────────────────────

const GO_SYMBOL_QUERY: &str = r#"
    (function_declaration name: (identifier) @name)
    (method_declaration   name: (field_identifier) @name)
    (type_declaration
        (type_spec name: (type_identifier) @name))
    (var_declaration
        (var_spec name: (identifier) @name))
    (const_declaration
        (const_spec name: (identifier) @name))
"#;

// Captures call edges for the interprocedural call graph.
// Two patterns: direct identifier calls and selector (pkg/receiver method) calls.
const GO_CALL_QUERY: &str = r#"
    (function_declaration name: (identifier) @caller
        body: (block
            (expression_statement
                (call_expression function: (identifier) @call))))

    (function_declaration name: (identifier) @caller
        body: (block
            (expression_statement
                (call_expression
                    function: (selector_expression
                        field: (field_identifier) @call)))))

    (method_declaration name: (field_identifier) @caller
        body: (block
            (expression_statement
                (call_expression function: (identifier) @call))))

    (method_declaration name: (field_identifier) @caller
        body: (block
            (expression_statement
                (call_expression
                    function: (selector_expression
                        field: (field_identifier) @call)))))

    (function_declaration name: (identifier) @caller
        body: (block
            (short_var_declaration
                right: (call_expression function: (identifier) @call))))

    (function_declaration name: (identifier) @caller
        body: (block
            (short_var_declaration
                right: (call_expression
                    function: (selector_expression
                        field: (field_identifier) @call)))))
"#;

// ── GoSpec ────────────────────────────────────────────────────────────────────

/// [`LanguageSpec`] for Go (`.go`).
///
/// Distinguishes `method_declaration` from `function_declaration`, resolves
/// selector fields through `field_identifier`, and recognizes the language's
/// error guard (`if err != nil { return … }`) and `:=` declarations.
#[derive(Debug)]
pub struct GoSpec;

impl LanguageSpec for GoSpec {
    fn name(&self) -> &'static str {
        "go"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["go"]
    }

    fn tree_sitter_language(&self) -> tree_sitter::Language {
        #[cfg(feature = "go")]
        return tree_sitter_go::LANGUAGE.into();
        #[cfg(not(feature = "go"))]
        panic!("frensense-lang: 'go' feature not enabled");
    }

    fn classify(&self, kind: &str) -> NodeRole {
        classify_go(kind)
    }

    // tree-sitter-go: `selector_expression` property children are
    // `field_identifier`, a named field, not a computed index.
    fn is_property_kind(&self, kind: &str) -> bool {
        kind == "field_identifier"
    }

    fn is_function_value(&self, kind: &str) -> bool {
        kind == "func_literal"
    }

    /// Go-specific: detect `if err != nil { return … }`.
    fn is_error_guard<'tree>(&self, node: Node<'tree>, source: &str) -> bool {
        go_is_error_guard(node, source)
    }

    fn wrap_region(&self, code: &str) -> String {
        format!("func _region() {{\n{}\n}}", code)
    }

    fn import_node_kinds(&self) -> &'static [&'static str] {
        &["import_declaration", "import_spec"]
    }

    fn extract_imports<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<Import> {
        extract_go_imports(root, source)
    }

    fn extract_exports<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<Export> {
        ModuleItem::public_exports(go_module_items(root, source))
    }

    fn extract_module_items<'tree>(&self, root: Node<'tree>, source: &str) -> Vec<ModuleItem> {
        go_module_items(root, source)
    }

    fn symbol_query(&self) -> Option<&'static str> {
        Some(GO_SYMBOL_QUERY)
    }
    fn call_query(&self) -> Option<&'static str> {
        Some(GO_CALL_QUERY)
    }

    fn package_category(&self, pkg: &str) -> Option<PackageCategory> {
        go_package_category(pkg)
    }

    fn classify_param_taint(
        &self,
        name: Option<&str>,
        type_annotation: Option<&str>,
    ) -> Option<TaintOrigin> {
        go_classify_param(name, type_annotation)
    }

    fn is_http_route_decorator(&self, _: &str) -> bool {
        // Go has no decorator syntax; route registration is detected via
        // route-registration patterns and the call analysis.
        false
    }
}

// ── Module surface ────────────────────────────────────────────────────────────

/// Every package-level declaration.
///
/// Go's visibility rule is the identifier's first rune: an uppercase name is
/// exported from the package, anything else is not. There is no
/// crate-internal form, so the answer is always Public or Private.
fn go_module_items(root: Node<'_>, source: &str) -> Vec<ModuleItem> {
    let mut items = Vec::new();
    for i in 0..root.named_child_count() {
        let Some(child) = root.named_child(i) else {
            continue;
        };
        match child.kind() {
            "function_declaration" | "method_declaration" => {
                push_go_item(child, ItemKind::Function, source, &mut items);
            }
            "type_declaration" => {
                for j in 0..child.named_child_count() {
                    let Some(spec) = child.named_child(j) else {
                        continue;
                    };
                    if matches!(spec.kind(), "type_spec" | "type_alias") {
                        push_go_item(spec, ItemKind::Type, source, &mut items);
                    }
                }
            }
            "var_declaration" | "const_declaration" => {
                let kind = if child.kind() == "var_declaration" {
                    ItemKind::Variable
                } else {
                    ItemKind::Constant
                };
                for j in 0..child.named_child_count() {
                    let Some(spec) = child.named_child(j) else {
                        continue;
                    };
                    if !matches!(spec.kind(), "var_spec" | "const_spec") {
                        continue;
                    }
                    // A spec may bind several names: `var a, b int`.
                    for k in 0..spec.named_child_count() {
                        if let Some(name) = spec.named_child(k) {
                            if name.kind() == "identifier" {
                                push_go_named(name, kind, source, &mut items);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    items
}

fn push_go_item(node: Node<'_>, kind: ItemKind, source: &str, out: &mut Vec<ModuleItem>) {
    if let Some(name) = node.child_by_field_name("name") {
        push_go_named(name, kind, source, out);
    }
}

fn push_go_named(name: Node<'_>, kind: ItemKind, source: &str, out: &mut Vec<ModuleItem>) {
    let text = node_text(name, source);
    let visibility = if text.chars().next().is_some_and(|c| c.is_uppercase()) {
        Visibility::Public
    } else {
        Visibility::Private
    };
    out.push(ModuleItem {
        name: text.to_owned(),
        kind,
        visibility,
    });
}
