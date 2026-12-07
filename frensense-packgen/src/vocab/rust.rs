// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Rust provider vocabulary, translated verbatim from
//! `frensense-lang`'s `providers/rust_lang.rs` (Phase 6.3c; lang's copy deleted
//! in 6.3d - this static data is the sole source).

use super::LanguageVocab;
use super::call_last_segment;
use crate::role_map::{PropagatorRule, SanitizerKind};

fn rust_classify_sanitizer(call: &str) -> Option<SanitizerKind> {
    match call_last_segment(call) {
        // Numeric parse: `"42".parse::<u64>()` - kills injection
        "parse" => Some(SanitizerKind::Full),
        // HTML
        "clean" | "ammonia" | "escape_html" => Some(SanitizerKind::HtmlEscape),
        // URL
        "encode" | "percent_encode" | "utf8_percent_encode" => Some(SanitizerKind::UrlEncode),
        // Path: `canonicalize`/`normalize` resolve traversal away; the
        // basename extractor `Path::file_name()` drops every directory
        // component, so a traversal payload cannot survive it.
        "canonicalize" | "normalize" | "file_name" => Some(SanitizerKind::PathNormalize),
        _ => None,
    }
}

pub(super) static RUST_SINK_SIGNATURES: &[(&str, &[usize], bool)] = &[
    // ── ORM finders: SeaORM `find_by_id`, the Mongo driver `find_one`,
    //    Diesel `find(pk)`. The key argument decides which record is read. ──
    ("find_by_id", &[0], false),
    ("find_one", &[0], false),
    ("find", &[0], false),
    // ── rusqlite / tokio-postgres / mysql_async: execute(sql, params) ──
    ("execute", &[0], true),
    // ── sqlx: query/query_as(sql) + fetch_*, builder takes SQL in slot 0 ──
    ("query", &[0], true),
    ("query_as", &[0], true),
    ("fetch", &[0], true),
    ("fetch_one", &[0], true),
    ("fetch_all", &[0], true),
    // ── diesel / generic prepare ──
    ("prepare", &[0], true),
    // ── std::process::Command / tokio::process::Command ──
    ("Command::new", &[0], false),
    ("std::process::Command::new", &[0], false),
    ("tokio::process::Command::new", &[0], false),
    ("process::Command::new", &[0], false),
];

pub(super) static RUST_PROPAGATORS: &[PropagatorRule] = &[
    // format! - any arg taints the return
    PropagatorRule {
        call: "format",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "format_args",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "write",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "writeln",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "println",
        tainted_arg: None,
        tainted_receiver: false,
    },
    // String conversions - receiver taints return
    PropagatorRule {
        call: "to_string",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "to_owned",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "clone",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "into",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "as_str",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "as_bytes",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "as_ref",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "from_utf8",
        tainted_arg: Some(0),
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "from",
        tainted_arg: Some(0),
        tainted_receiver: false,
    },
    // String methods
    PropagatorRule {
        call: "replace",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "to_lowercase",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "to_uppercase",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "trim",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "trim_start",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "trim_end",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "split",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "join",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "concat",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "push_str",
        tainted_arg: Some(0),
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "push",
        tainted_arg: Some(0),
        tainted_receiver: true,
    },
    // Iterator adaptors
    PropagatorRule {
        call: "map",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "filter",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "collect",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "flat_map",
        tainted_arg: None,
        tainted_receiver: true,
    },
    // unwrap / expect: propagates taint from Result<T,_> / Option<T>
    PropagatorRule {
        call: "unwrap",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "expect",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "unwrap_or",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "ok",
        tainted_arg: None,
        tainted_receiver: true,
    },
    PropagatorRule {
        call: "ok_or",
        tainted_arg: None,
        tainted_receiver: true,
    },
    // Monadic combinator
    PropagatorRule {
        call: "and_then",
        tainted_arg: None,
        tainted_receiver: true,
    },
    // Result / Option constructors: argument taints return
    PropagatorRule {
        call: "Ok",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "Some",
        tainted_arg: None,
        tainted_receiver: false,
    },
];

pub(super) static RUST_REQUEST_PARAM_NAMES: &[&str] =
    // Axum/Actix: parameter names matter less than types; type-based
    // detection via classify_param_taint is the primary mechanism.
    // Only type-based extractors are sources; a request handle is not one
    // (`req.rocket()`, `req.limits()`). Its data accessors are patterns.
    &[];

pub(super) static RUST_SINK_NAMES: &[(&str, crate::role_map::SinkLabel)] = &[
    // SQL Injection
    ("execute", crate::role_map::SinkLabel::SqlInjection),
    ("fetch", crate::role_map::SinkLabel::SqlInjection),
    ("fetch_one", crate::role_map::SinkLabel::SqlInjection),
    ("fetch_all", crate::role_map::SinkLabel::SqlInjection),
    ("query", crate::role_map::SinkLabel::SqlInjection),
    ("query_as", crate::role_map::SinkLabel::SqlInjection),
    ("raw_sql", crate::role_map::SinkLabel::SqlInjection),
    ("executeRaw", crate::role_map::SinkLabel::SqlInjection),
    ("queryRaw", crate::role_map::SinkLabel::SqlInjection),
    ("prepare", crate::role_map::SinkLabel::SqlInjection),
    // diesel's raw escape hatch: `sql_query(sql)` interpolates a SQL string
    // (the DSL, `users::table.filter(..)`, binds parameters instead).
    ("sql_query", crate::role_map::SinkLabel::SqlInjection),
    // Command Injection
    ("Command", crate::role_map::SinkLabel::CommandInjection),
    ("Command::new", crate::role_map::SinkLabel::CommandInjection),
    (
        "std::process::Command::new",
        crate::role_map::SinkLabel::CommandInjection,
    ),
    (
        "tokio::process::Command::new",
        crate::role_map::SinkLabel::CommandInjection,
    ),
    (
        "process::Command::new",
        crate::role_map::SinkLabel::CommandInjection,
    ),
    ("arg", crate::role_map::SinkLabel::CommandInjection),
    ("args", crate::role_map::SinkLabel::CommandInjection),
    ("exec", crate::role_map::SinkLabel::CommandInjection),
    // Path Traversal
    ("read", crate::role_map::SinkLabel::PathTraversal),
    ("read_to_string", crate::role_map::SinkLabel::PathTraversal),
    ("open", crate::role_map::SinkLabel::PathTraversal),
    ("create", crate::role_map::SinkLabel::PathTraversal),
    ("write", crate::role_map::SinkLabel::PathTraversal),
    // SSRF
    ("reqwest::get", crate::role_map::SinkLabel::Ssrf),
    ("Client::get", crate::role_map::SinkLabel::Ssrf),
    ("ureq::get", crate::role_map::SinkLabel::Ssrf),
    ("get", crate::role_map::SinkLabel::Ssrf),
    ("post", crate::role_map::SinkLabel::Ssrf),
    ("send", crate::role_map::SinkLabel::Ssrf),
    ("request", crate::role_map::SinkLabel::Ssrf),
    ("client.get", crate::role_map::SinkLabel::Ssrf),
    ("client.post", crate::role_map::SinkLabel::Ssrf),
    ("client.put", crate::role_map::SinkLabel::Ssrf),
    ("client.patch", crate::role_map::SinkLabel::Ssrf),
    ("client.head", crate::role_map::SinkLabel::Ssrf),
    ("client.request", crate::role_map::SinkLabel::Ssrf),
    ("http_client.get", crate::role_map::SinkLabel::Ssrf),
    ("http_client.post", crate::role_map::SinkLabel::Ssrf),
    ("http_client.put", crate::role_map::SinkLabel::Ssrf),
    ("http_client.patch", crate::role_map::SinkLabel::Ssrf),
    ("http_client.head", crate::role_map::SinkLabel::Ssrf),
    ("http_client.request", crate::role_map::SinkLabel::Ssrf),
    ("httpclient.get", crate::role_map::SinkLabel::Ssrf),
    ("httpclient.post", crate::role_map::SinkLabel::Ssrf),
    ("httpclient.put", crate::role_map::SinkLabel::Ssrf),
    ("httpclient.patch", crate::role_map::SinkLabel::Ssrf),
    ("httpclient.head", crate::role_map::SinkLabel::Ssrf),
    ("httpclient.request", crate::role_map::SinkLabel::Ssrf),
    ("reqwest.get", crate::role_map::SinkLabel::Ssrf),
    ("reqwest.post", crate::role_map::SinkLabel::Ssrf),
    ("reqwest.put", crate::role_map::SinkLabel::Ssrf),
    ("reqwest.patch", crate::role_map::SinkLabel::Ssrf),
    ("reqwest.head", crate::role_map::SinkLabel::Ssrf),
    ("reqwest.request", crate::role_map::SinkLabel::Ssrf),
    ("http.get", crate::role_map::SinkLabel::Ssrf),
    ("http.post", crate::role_map::SinkLabel::Ssrf),
    ("http.put", crate::role_map::SinkLabel::Ssrf),
    ("http.patch", crate::role_map::SinkLabel::Ssrf),
    ("http.head", crate::role_map::SinkLabel::Ssrf),
    ("http.request", crate::role_map::SinkLabel::Ssrf),
    ("agent.get", crate::role_map::SinkLabel::Ssrf),
    ("agent.post", crate::role_map::SinkLabel::Ssrf),
    ("agent.put", crate::role_map::SinkLabel::Ssrf),
    ("agent.patch", crate::role_map::SinkLabel::Ssrf),
    ("agent.head", crate::role_map::SinkLabel::Ssrf),
    ("agent.request", crate::role_map::SinkLabel::Ssrf),
    ("fs::read", crate::role_map::SinkLabel::PathTraversal),
    ("fs::write", crate::role_map::SinkLabel::PathTraversal),
    // Open Redirect
    ("redirect", crate::role_map::SinkLabel::OpenRedirect),
    // Reflected XSS: `axum::response::Html(body)` writes the body into the
    // response verbatim (compare the escaped `Html` wrapper from a template).
    ("Html", crate::role_map::SinkLabel::XssReflected),
    // SSTI
    ("render", crate::role_map::SinkLabel::TemplateSsti),
    // Unsafe Memory
    ("transmute", crate::role_map::SinkLabel::UnsafeMemory),
    ("transmute_copy", crate::role_map::SinkLabel::UnsafeMemory),
    (
        "from_utf8_unchecked",
        crate::role_map::SinkLabel::UnsafeMemory,
    ),
    ("from_raw_parts", crate::role_map::SinkLabel::UnsafeMemory),
    // Unsafe Deserialization
    (
        "bincode::deserialize",
        crate::role_map::SinkLabel::UnsafeDeserialize,
    ),
    (
        "serde_json::from_str",
        crate::role_map::SinkLabel::UnsafeDeserialize,
    ),
    (
        "serde_json::from_value",
        crate::role_map::SinkLabel::UnsafeDeserialize,
    ),
    (
        "serde_pickle::from_slice",
        crate::role_map::SinkLabel::UnsafeDeserialize,
    ),
    // MongoDB / ORM (snake_case mongodb-crate verbs; camelCase JS
    // driver names like findOne/insertMany are not Rust APIs)
    ("find_one", crate::role_map::SinkLabel::NoSqlInjection),
    ("find_many", crate::role_map::SinkLabel::NoSqlInjection),
    (
        "Collection::find",
        crate::role_map::SinkLabel::NoSqlInjection,
    ),
    // Log Leak
    ("log", crate::role_map::SinkLabel::LogLeak),
    ("error", crate::role_map::SinkLabel::LogLeak),
    ("info", crate::role_map::SinkLabel::LogLeak),
    ("debug", crate::role_map::SinkLabel::LogLeak),
];

pub(super) static RUST_SOURCE_PATTERNS: &[&str] = &[
    // Axum
    "Json",
    "Path",
    "Query",
    "Form",
    "Bytes",
    "Multipart",
    // Actix
    "web::Json",
    "web::Path",
    "web::Query",
    "web::Form",
    "req.headers",
    "req.uri",
    "req.query_string",
    "req.match_info",
    "req.cookie",
    "request.headers",
    "request.uri",
    // Environment
    "std::env::var",
    "env::var",
];

pub(super) static RUST_SANITIZER_NAMES: &[&str] = &[
    "escape_html",
    "urlencoding::encode",
    "shell_words::quote",
    "atoi",
    // `"42".parse::<i64>()` yields a typed number - no injection payload
    // survives it (the classifier maps it to Full).
    "parse",
    // `Path::new(p).file_name()` - basename only.
    "file_name",
];

/// Identity payload keys a Rust finder call may carry. The same names the
/// JS vocabulary uses, plus the `owner_id` spelling Rust schemas favour.
/// HTTP client calls a Rust module issues requests with.
static RUST_HTTP_CLIENTS: &[&str] = &[
    "reqwest::get",
    "reqwest::Client::get",
    "Client::get",
    "Client::post",
    "hyper::Client",
    "ureq::get",
];

static RUST_IDOR_IDENTITY_KEYS: &[&str] = &["id", "_id", "owner_id", "user_id", "tenant_id"];

/// ORM finder/updater methods whose identity argument is request-shaped
/// (SeaORM, the Mongo driver, Diesel). Deliberately not the whole query
/// builder: `get`/`find` on a map or iterator is a collection read, and the
/// relational check must stay silent on those.
static RUST_IDOR_SINKS: &[(&str, &[&str])] = &[
    ("find_by_id", RUST_IDOR_IDENTITY_KEYS),
    ("find_one", RUST_IDOR_IDENTITY_KEYS),
    ("find", RUST_IDOR_IDENTITY_KEYS),
];

pub(super) const RUST_VOCAB: LanguageVocab = LanguageVocab {
    language: "rust",
    ambiguous_verbs: crate::data::BOOTSTRAP_AMBIGUOUS_VERBS,
    global_only_sinks: &[],
    package_scoped_sinks: &[],
    sink_names: RUST_SINK_NAMES,
    sink_signatures: RUST_SINK_SIGNATURES,
    idor_sinks: RUST_IDOR_SINKS,
    source_patterns: RUST_SOURCE_PATTERNS,
    request_param_names: RUST_REQUEST_PARAM_NAMES,
    benign_member_paths: &[],
    sanitizer_names: RUST_SANITIZER_NAMES,
    classify_sanitizer: rust_classify_sanitizer,
    propagators: RUST_PROPAGATORS,
    session_roots: &[],
    route_patterns: &[],
    http_clients: RUST_HTTP_CLIENTS,
    policies: &[],
};

pub(crate) fn vocab() -> &'static LanguageVocab {
    &RUST_VOCAB
}
