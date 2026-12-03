// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The v4 payload shape, read-only since v5.

use super::super::legacy::LearnedFactEntryV5;

/// The v4 payload shape: patterns plus learned facts, no `policy_pack`.
/// Read-only since v5 - kept so v4 bundles keep loading through the
/// version-branched load in [`load_bundle`].
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub(super) struct V4Payload {
    pub patterns: Vec<V4Pattern>,
    #[serde(default)]
    pub learned_facts: Vec<LearnedFactEntryV5>,
}

/// The v4 per-family advisory shape, frozen: bincode is positional, so
/// widening [`BundlePattern`] (the `rules` join) must not touch bytes
/// v4 bundles already shipped with.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub(super) struct V4Pattern {
    pub(super) id: String,
    pub(super) observation: Option<String>,
    pub(super) impact: Option<String>,
    pub(super) improvement: Option<String>,
    pub(super) cwe: Option<String>,
    pub(super) cvss: Option<f32>,
    pub(super) owasp: Option<String>,
    pub(super) severity: Option<String>,
}
