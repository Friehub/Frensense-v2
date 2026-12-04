// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Nuxt 3, Nitro, h3, and ofetch provider vocabulary.
//!
//! Covers:
//! - `h3`: server event handlers, redirects, header injections, request extractors
//! - `ofetch`: HTTP client `$fetch` SSRF sink
//! - `nuxt`: data fetching hooks (`useFetch`, `useAsyncData`) and navigation (`navigateTo`)
use crate::vocab::PackageSinkTable;

use crate::role_map::SinkLabel;

/// Package-scoped sinks for Nuxt, Nitro, h3, and ofetch (`call`, `package`, `label`).
pub(super) static NUXT_PACKAGE_SCOPED_SINKS: PackageSinkTable = &[
    ("sendRedirect", "h3", SinkLabel::OpenRedirect, &[0]),
    (
        "setResponseHeader",
        "h3",
        SinkLabel::HeaderInjection,
        &[1, 2],
    ),
    (
        "appendResponseHeader",
        "h3",
        SinkLabel::HeaderInjection,
        &[1, 2],
    ),
    ("$fetch", "ofetch", SinkLabel::Ssrf, &[0]),
    ("$fetch", "nuxt", SinkLabel::Ssrf, &[0]),
    ("useFetch", "nuxt", SinkLabel::Ssrf, &[0]),
    ("useAsyncData", "nuxt", SinkLabel::Ssrf, &[0]),
    ("navigateTo", "nuxt", SinkLabel::OpenRedirect, &[0]),
];

/// Source patterns for h3 / Nitro request extractors and Nuxt event context.
pub(super) static NUXT_SOURCE_PATTERNS: &[&str] = &[
    "getQuery",
    "getValidatedQuery",
    "readBody",
    "readValidatedBody",
    "readRawBody",
    "readFormData",
    "readMultipartFormData",
    "getCookie",
    "parseCookies",
    "getRouterParam",
    "getRouterParams",
    "getHeader",
    "getHeaders",
    "getRequestURL",
    "event.node.req",
    "event.context",
];
