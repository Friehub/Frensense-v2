// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Python provider vocabulary, split per framework family (Phase 6.4).
//!
//! HTTP/Web frameworks (Flask, FastAPI, Django, aiohttp) knowledge lives in
//! `python/web.rs`, database/ORM knowledge in `python/db.rs`, and the
//! remaining sink/sanitizer/propagator lists in the matching files. This
//! module owns no static table of its own; it reassembles the single
//! `LanguageVocab` the pack emits, keeping framework knowledge together.

mod core;
mod db;
mod propagators;
mod sanitizers;
mod web;

use std::sync::LazyLock;

use super::LanguageVocab;

/// Identity payload keys a Python finder call may carry (`filter(id=...)`,
/// `get_object_or_404(pk=...)`). These are the fields the relational check
/// treats as "which record", and they are what makes a finder call an
/// access-control question at all.
/// Route-registration call shapes (Flask/FastAPI/blueprint). Matched as a
/// suffix of the callee text, so `app.route` covers `app.route(...)` wherever
/// the receiver is named. Django's bare `path(...)` is deliberately absent:
/// `path` is also `pathlib`/`os.path` vocabulary, and a false registration
/// would taint arbitrary function parameters.
static PY_ROUTE_PATTERNS: &[&str] = &[
    "app.route",
    "app.get",
    "app.post",
    "app.put",
    "app.patch",
    "app.delete",
    "router.get",
    "router.post",
    "router.put",
    "router.patch",
    "router.delete",
    "bp.route",
    "blueprint.route",
];

/// HTTP client calls a Python module issues requests with.
static PY_HTTP_CLIENTS: &[&str] = &[
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.delete",
    "urllib.request.urlopen",
    "urlopen",
];

static PY_IDOR_IDENTITY_KEYS: &[&str] = &["pk", "id", "slug", "uuid", "object_id", "key"];

/// ORM finder/updater methods whose identity argument is request-shaped.
/// Framework-agnostic by choice: Django (`objects.filter`,
/// `get_object_or_404`) and SQLAlchemy/MongoEngine (`filter_by`,
/// `find_by_id`, `find_one`) use these names, and a receiver on an unknown
/// object is never enough to invent a claim - the check still needs a
/// request-derived key and a missing ownership proof.
static PY_IDOR_SINKS: &[(&str, &[&str])] = &[
    ("filter", PY_IDOR_IDENTITY_KEYS),
    ("filter_by", PY_IDOR_IDENTITY_KEYS),
    ("get_object_or_404", PY_IDOR_IDENTITY_KEYS),
    ("get_or_404", PY_IDOR_IDENTITY_KEYS),
    ("get_by_id", PY_IDOR_IDENTITY_KEYS),
    ("get_by_pk", PY_IDOR_IDENTITY_KEYS),
    ("find_by_id", PY_IDOR_IDENTITY_KEYS),
    ("find_one", PY_IDOR_IDENTITY_KEYS),
    ("find_one_or_404", PY_IDOR_IDENTITY_KEYS),
    ("first_or_404", PY_IDOR_IDENTITY_KEYS),
];

/// Assemble the full Python `LanguageVocab` from the per-framework
/// family files.
pub(crate) fn vocab() -> &'static LanguageVocab {
    static V: LazyLock<LanguageVocab> = LazyLock::new(|| {
        // Concat the web-framework and framework-agnostic sink names into
        // a single flat list for `LanguageVocab`. The `Vec` is leaked into
        // the static so the returned `&'static` slice stays valid for the
        // process lifetime.
        let mut sink_names = Vec::<(&str, crate::role_map::SinkLabel)>::new();
        sink_names.extend_from_slice(web::PY_WEB_SINKS);
        sink_names.extend_from_slice(core::PY_CORE_SINKS);
        let sink_names = Box::leak(Box::new(sink_names));

        LanguageVocab {
            language: "python",
            ambiguous_verbs: crate::data::BOOTSTRAP_AMBIGUOUS_VERBS,
            // Python builtins: the bare name IS the API, and a
            // receiver-qualified call on an unrelated receiver is not the
            // builtin (WI-12). `eval`/`exec`/`compile`/`open` are the
            // language's own functions; `x.eval(t)`, `x.open(t)` are
            // ordinary methods on somebody else's object.
            global_only_sinks: &["eval", "compile", "open"],
            package_scoped_sinks: &[],
            sink_names: sink_names.as_slice(),
            sink_signatures: db::PY_SINK_SIGNATURES,
            // Django ORM / SQLAlchemy finder methods: the payload keys are
            // the identity fields a request can name. `get` alone is left
            // out on purpose - it is also `dict.get` and `cache.get`, and a
            // bare-name match would claim every keyed lookup.
            idor_sinks: PY_IDOR_SINKS,
            source_patterns: web::PY_SOURCE_PATTERNS,
            request_param_names: web::PY_REQUEST_PARAM_NAMES,
            benign_member_paths: &[],
            sanitizer_names: sanitizers::PY_SANITIZER_NAMES,
            classify_sanitizer: sanitizers::python_classify_sanitizer,
            propagators: propagators::PYTHON_PROPAGATORS,
            session_roots: &[],
            route_patterns: PY_ROUTE_PATTERNS,
            http_clients: PY_HTTP_CLIENTS,
            policies: web::PY_POLICIES,
        }
    });
    &V
}
