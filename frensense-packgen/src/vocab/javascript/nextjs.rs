// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Next.js provider vocabulary: package-scoped sinks, signatures, and sources.
//!
//! Covers Next.js App Router and Pages Router:
//! - `next/server`: `NextResponse.redirect`, `NextResponse.rewrite`, `NextResponse.json`
//! - `next/navigation`: `redirect`, `permanentRedirect`, `useSearchParams`, `useParams`, `usePathname`
//! - `next/headers`: `cookies()`, `headers()`
//! - `next/cache`: `revalidatePath`, `revalidateTag`
use crate::vocab::PackageSinkTable;

use crate::role_map::SinkLabel;

/// Package-scoped sinks for Next.js (`call`, `package`, `label`).
pub(super) static NEXTJS_PACKAGE_SCOPED_SINKS: PackageSinkTable = &[
    (
        "NextResponse.redirect",
        "next/server",
        SinkLabel::OpenRedirect,
        &[0],
    ),
    (
        "NextResponse.rewrite",
        "next/server",
        SinkLabel::OpenRedirect,
        &[0],
    ),
    (
        "NextResponse.json",
        "next/server",
        SinkLabel::ResponseLeak,
        &[0],
    ),
    ("redirect", "next/navigation", SinkLabel::OpenRedirect, &[0]),
    (
        "permanentRedirect",
        "next/navigation",
        SinkLabel::OpenRedirect,
        &[0],
    ),
    (
        "revalidatePath",
        "next/cache",
        SinkLabel::StorageWrite,
        &[0],
    ),
    ("revalidateTag", "next/cache", SinkLabel::StorageWrite, &[0]),
];

/// Source patterns for Next.js request extractors, navigation hooks, and URL accessors.
pub(super) static NEXTJS_SOURCE_PATTERNS: &[&str] = &[
    // next/headers function call sources
    "cookies",
    "headers",
    // next/navigation hooks
    "useSearchParams",
    "useParams",
    "usePathname",
    // NextRequest URL accessors
    "request.nextUrl.searchParams",
    "request.nextUrl.pathname",
    "req.nextUrl.searchParams",
    "req.nextUrl.pathname",
    // Next.js App Router PageProps / parameter destructuring
    "searchParams",
    // App Router request-scoped APIs: `draftMode()` is attacker-controlled
    // when it is on, and the layout segment hooks expose the raw URL path.
    "draftMode",
    "useSelectedLayoutSegments",
    // Pages Router route object (`next/router`): `router.query` holds the
    // parsed query string, which the App Router spells `searchParams`.
    "router.query",
];
