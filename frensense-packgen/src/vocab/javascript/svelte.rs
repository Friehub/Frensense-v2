// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Svelte and SvelteKit provider vocabulary.
//!
//! The template surface is lowered by the language spec, not here: `{@html}`
//! and `innerHTML={…}` are recognised as template writes in
//! `frensense-lang/src/providers/javascript/spec_svelte.rs`. What this module
//! adds is the JavaScript API surface around them.
//!
//! - `svelte/internal` / `svelte/internal/client`: `set_inner_html`, the
//!   runtime call the compiler emits for an `{@html}` block. Code that reaches
//!   for it directly is writing raw markup, and the value is the second
//!   argument (node, html).
//! - `@sveltejs/kit`: `setHeaders(headers)` on the server (header injection),
//!   and the load/request accessors that carry attacker input are sources.
//!
//! `@sveltejs/kit`'s `redirect(status, location)` is deliberately absent: the
//! bare `redirect` sink already owns that name for every JS/TS pack (slot 0),
//! and a bare rule wins over a scoped one, so a scoped row here would install
//! a slot map the analysis never consults.
//!
//! Every sink row is package-qualified, so it installs under
//! `(javascript|typescript, package)` and fires only when the call's import
//! origin resolves to that package.
use crate::vocab::PackageSinkTable;

use crate::role_map::SinkLabel;

/// Package-scoped sinks for Svelte internals and SvelteKit (`call`, `package`,
/// `label`, dangerous slots).
pub(super) static SVELTE_PACKAGE_SCOPED_SINKS: PackageSinkTable = &[
    ("set_inner_html", "svelte/internal", SinkLabel::XssDom, &[1]),
    (
        "set_inner_html",
        "svelte/internal/client",
        SinkLabel::XssDom,
        &[1],
    ),
    (
        "setHeaders",
        "@sveltejs/kit",
        SinkLabel::HeaderInjection,
        &[0],
    ),
];

/// Source patterns for SvelteKit load-function and page objects.
pub(super) static SVELTE_SOURCE_PATTERNS: &[&str] = &[
    "event.url.searchParams",
    "event.url.pathname",
    "event.params",
    "event.request",
    "page.url.searchParams",
    "page.url.pathname",
    "page.params",
    "$page.url.searchParams",
];
