// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Angular's sanitizer-bypass sinks.
//!
//! Angular sanitizes markup bindings (`[innerHTML]`, `[outerHTML]`,
//! `[srcdoc]`) by default, so the binding is not the XSS point. A value only
//! becomes dangerous when it is marked trusted with
//! `DomSanitizer.bypassSecurityTrust*`, which makes the next binding set it
//! verbatim. These calls are therefore the sinks; the language spec reports
//! the bindings that contain them.

use crate::role_map::SinkLabel;

pub(super) static ANGULAR_SINK_NAMES: &[(&str, SinkLabel)] = &[
    ("bypassSecurityTrustHtml", SinkLabel::XssDom),
    ("bypassSecurityTrustScript", SinkLabel::XssDom),
    ("bypassSecurityTrustStyle", SinkLabel::XssDom),
    ("bypassSecurityTrustUrl", SinkLabel::XssDom),
    ("bypassSecurityTrustResourceUrl", SinkLabel::XssDom),
];

/// Inputs that arrive from the URL rather than from a request body.
///
/// An Angular component reads its route input from an injected
/// `ActivatedRoute`, and the router's parameter maps are the only place those
/// values come from. The bare `params`/`query` request names are not enough:
/// a snapshot map ([`ParamMap`]) is an object, so `snapshot.paramMap.get(\'id\')`
/// never matched it. Package qualification is on the sink side; a source is a
/// pattern, so these are the dotted accessor shapes only an Angular app has.
pub(super) static ANGULAR_SOURCE_PATTERNS: &[&str] = &[
    // The injected route field, by its two conventional names.
    "route.snapshot.params",
    "route.snapshot.queryParams",
    "route.snapshot.queryParamMap",
    "route.snapshot.paramMap",
    "route.snapshot.fragment",
    "route.snapshot.url",
    "activatedRoute.snapshot.params",
    "activatedRoute.snapshot.queryParams",
    "activatedRoute.snapshot.queryParamMap",
    "activatedRoute.snapshot.paramMap",
    "activatedRoute.snapshot",
    // A destructured snapshot (`const { snapshot } = route`), and the maps
    // read through their own names after `route.snapshot` is narrowed.
    "snapshot.params",
    "snapshot.queryParams",
    "snapshot.queryParamMap",
    "snapshot.paramMap",
    "snapshot.fragment",
];
