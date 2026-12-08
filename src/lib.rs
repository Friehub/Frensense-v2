// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
//! Frensense consumer library: the CLI, MCP, and reporting layer over the
//! `frensense-engine` compiler.
//!
//! This crate owns no analysis logic. It collects files, hands them to
//! [`frensense_engine::scan`], and renders flow-derived findings.

pub mod cli;
pub mod engine;
pub mod explain;
pub mod identity;
pub mod lsp;
pub mod mcp;
pub mod parser;
pub mod policy;
pub mod reporter;

pub use engine::Engine;

use std::path::Path;
use thiserror::Error;

pub use frensense_engine::FileId;

pub const FRENSENSE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version of the *report* schema - the JSON/SARIF envelope this CLI emits.
///
/// Distinct from the engine's fact-vocabulary fingerprint and the bundler's
/// `BUNDLE_VERSION`: those govern `.frc` bundles; this governs the shape of
/// `--format json` / `--format sarif` output. Bump it whenever a field is
/// renamed, removed, or changes type in any emitted report. The golden
/// fixtures in `tests/` move with it so a silent shape change fails CI.
pub const REPORT_SCHEMA_VERSION: u32 = 3;

/// Advisory severity ranking - declared in `frensense-lang` alongside the
/// per-language rule registries; re-exported here so every reporter surface
/// (`cli`, `lsp`, `mcp`) keeps the `crate::Severity` path.
pub use frensense_lang::{Profile, RuleTier, Severity};

/// A single finding, rendered compiler-style: where, what, why, how to fix.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[must_use]
#[non_exhaustive]
pub struct Advisory {
    pub title: String,
    pub file_id: FileId,
    pub file_path: String,
    pub severity: Severity,
    /// Evidence score used by optional confidence filtering. This is not a
    /// calibrated probability. Checker findings use a heuristic score by
    /// knowledge provenance (`Spec` = `0.95`, `Authored` = `0.90`, `Learned`
    /// = `0.75`); a taint finding with a proved flow uses `1.0`. Severity
    /// expresses impact if the finding is valid, not confidence.
    pub confidence: f64,
    pub observation: String,
    pub impact: String,
    pub improvement: String,
    pub line: u32,
    /// Last line of the finding's span (defaults to `line`). Multi-line
    /// findings, an allowlist definition, a large expression, report the
    /// full extent so consumers and scorers can match against any line the
    /// finding actually covers.
    #[serde(default)]
    pub end_line: u32,
    pub column: u32,
    pub start_byte: u32,
    pub end_byte: u32,
    pub original_content: String,
    pub enclosing_symbol: Option<String>,
    pub fingerprint: String,
    /// Stable rule id (`taint.sql-injection`, `check.weak-hash`,
    /// `policy.<id>`). Never finding-specific text: reporters group,
    /// suppress and trend by this. Empty only for advisories built outside
    /// the engine; use [`Advisory::rule_id`] for a guaranteed value.
    #[serde(default)]
    pub rule_id: String,
    pub requires_human: bool,
    pub tags: Vec<String>,
    /// Precision tier governing profile filtering.
    #[serde(default)]
    pub tier: RuleTier,
    /// Per-step descriptions of the taint flow (source→sink) plus the byte
    /// offset of each step, when the engine captured a path. Empty for
    /// non-dataflow findings. Rendered into SARIF `codeFlows`.
    #[serde(default)]
    pub taint_steps: Vec<(String, Option<(String, usize)>)>,
}

impl Advisory {
    /// Create an advisory with common defaults pre-filled.
    pub fn bare(
        title: impl Into<String>,
        severity: Severity,
        file_id: FileId,
        file_path: &Path,
        observation: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            file_id,
            file_path: file_path.display().to_string(),
            severity,
            confidence: 0.5,
            observation: observation.into(),
            impact: String::new(),
            improvement: String::new(),
            line: 0,
            end_line: 0,
            column: 0,
            start_byte: 0,
            end_byte: 0,
            original_content: String::new(),
            enclosing_symbol: None,
            fingerprint: String::new(),
            rule_id: String::new(),
            requires_human: true,
            tags: Vec::new(),
            tier: RuleTier::Stable,
            taint_steps: Vec::new(),
        }
    }

    pub fn with_rule_id(mut self, id: impl Into<String>) -> Self {
        self.rule_id = id.into();
        self
    }

    /// The rule id, or a lowercase-kebab id derived from the title when
    /// the producer did not set one, so reporters never emit finding text
    /// as an id.
    #[must_use]
    pub fn rule_id(&self) -> String {
        if !self.rule_id.is_empty() {
            return self.rule_id.clone();
        }
        let mut slug = String::new();
        for ch in self.title.chars() {
            if ch.is_ascii_alphanumeric() {
                slug.push(ch.to_ascii_lowercase());
            } else if !slug.ends_with('-') && !slug.is_empty() {
                slug.push('-');
            }
            if slug.len() >= 48 {
                break;
            }
        }
        format!("policy.{}", slug.trim_end_matches('-'))
    }

    /// CWE ids carried in the tags, in order (`CWE-89`).
    #[must_use]
    pub fn cwe(&self) -> Vec<&str> {
        self.tags
            .iter()
            .map(String::as_str)
            .filter(|t| t.starts_with("CWE-"))
            .collect()
    }

    pub fn with_tier(mut self, tier: RuleTier) -> Self {
        self.tier = tier;
        self
    }

    /// Sets the evidence score used by optional confidence filtering.
    ///
    /// Expected values are in the inclusive `0.0..=1.0` range. The score is
    /// heuristic, not a calibrated probability; it is independent of
    /// severity and rule tier. The scanner applies confidence filtering only
    /// when a consumer explicitly configures a non-zero threshold.
    pub fn with_confidence(mut self, v: f64) -> Self {
        self.confidence = v;
        self
    }
    pub fn with_line(mut self, v: u32) -> Self {
        self.line = v;
        self
    }
    /// Set the span's last line; `line` remains the first.
    pub fn with_end_line(mut self, v: u32) -> Self {
        self.end_line = v;
        self
    }
    pub fn with_column(mut self, v: u32) -> Self {
        self.column = v;
        self
    }
    pub fn with_content(mut self, v: impl Into<String>) -> Self {
        self.original_content = v.into();
        self
    }
    pub fn with_impact(mut self, v: impl Into<String>) -> Self {
        self.impact = v.into();
        self
    }
    pub fn with_improvement(mut self, v: impl Into<String>) -> Self {
        self.improvement = v.into();
        self
    }
    pub fn with_enclosing_symbol(mut self, v: impl Into<String>) -> Self {
        self.enclosing_symbol = Some(v.into());
        self
    }
    pub fn with_tags<const N: usize>(mut self, tags: [&str; N]) -> Self {
        self.tags = tags.iter().map(std::string::ToString::to_string).collect();
        self
    }

    /// Stable identity key for baseline comparisons: the semantic
    /// fingerprint, which excludes line/column and therefore survives
    /// line shifts (see `stable_fingerprint` in the engine runner for
    /// what goes into the hash).
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.fingerprint
    }

    /// Display form of the stable ID: `<short-hash>@<file>:<line>`.
    /// The hash is the stable part (survives line shifts); the location
    /// is display context only, for humans correlating the ID with code.
    #[must_use]
    pub fn stable_id(&self) -> String {
        format!(
            "FRN-{}@{}:{}",
            &self.fingerprint[..12.min(self.fingerprint.len())],
            self.file_path,
            self.line
        )
    }
}

#[derive(Error, Debug)]
pub enum FrensenseError {
    #[error("Config error: {0}")]
    Config(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Engine error: {0}")]
    Engine(String),
}

pub type Result<T> = std::result::Result<T, FrensenseError>;
