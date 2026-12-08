// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Level {
    Error,
    Warn,
}

#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Issue {
    pub code: &'static str,
    pub level: Level,
    pub family: String,
    pub file: Option<String>,
    pub message: String,
}

/// One accepted-or-not family, for coverage tracking.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct FamilyRow {
    pub family: String,
    pub lang: String,
    pub class: Option<String>,
    pub purpose: Option<String>,
    pub has_heldout: bool,
    pub errors: usize,
}

#[derive(Debug, Default, Serialize)]
#[non_exhaustive]
pub struct Report {
    pub issues: Vec<Issue>,
    pub families: Vec<FamilyRow>,
}

impl Report {
    pub fn errors(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.level == Level::Error)
            .count()
    }
    pub fn warnings(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.level == Level::Warn)
            .count()
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Path to `bug_classes.json`. When `None`, looked up next to the corpus
    /// root and then one directory above it.
    pub classes: Option<PathBuf>,
    /// Treat a missing held-out pair as an error instead of a warning.
    pub require_heldout: bool,
    /// Compare each family's declared purpose with the bare engine's verdict.
    pub gate: bool,
    /// Call-set overlap at or above which two same-class, same-language
    /// positives count as near-duplicates.
    pub dup_threshold: f64,
    /// Held-out vs training similarity at or above which the held-out pair is
    /// treated as a copy.
    pub heldout_threshold: f64,
    /// Structural-clone similarity (identifiers and literals abstracted) at or
    /// above which two same-class, same-language positives are renamed copies.
    pub clone_threshold: f64,
    /// Offline advisory index (`advisories.json`); when set, every cited
    /// advisory must exist in it and agree with the family's CWE.
    pub advisories: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            classes: None,
            require_heldout: false,
            gate: true,
            dup_threshold: 0.8,
            heldout_threshold: 0.85,
            clone_threshold: 0.85,
            advisories: None,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[non_exhaustive]
pub struct ClassDef {
    pub id: String,
    pub name: String,
    pub cwe: String,
    #[serde(default)]
    pub related_cwe: Vec<String>,
    #[serde(default)]
    pub mechanism: String,
    #[serde(default)]
    pub priority: String,
}
/// One entry of `advisories.json`: `{ "CVE-2026-1": { "cwe": ["CWE-78"] } }`.
/// The index is produced by a separate, networked CI step
/// (`scripts/fetch_advisories.py`); the lint itself never touches the network,
/// so a run is deterministic and reproducible offline.
#[derive(Debug, Deserialize, Default, Clone)]
#[non_exhaustive]
pub struct Advisory {
    #[serde(default)]
    pub cwe: Vec<String>,
}
