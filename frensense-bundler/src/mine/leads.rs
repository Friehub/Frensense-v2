// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Lead parsing: where a mined candidate comes from and how its line is read.

use std::collections::BTreeMap;
use std::path::PathBuf;

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::{
    tables_from_exts_with_pack, FactTable, LearnedFactEntry,
};

/// Where a lead came from, for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeadSource {
    /// A library call named in an advisory, docs or a stub.
    Call,
    /// A vulnerable/fixed file pair (a fix commit's twin).
    Pair,
    /// A sink the bundle already ships (`--discover-sinks`).
    Bundle,
}

impl LeadSource {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Pair => "pair",
            Self::Bundle => "bundle",
        }
    }
}

/// One mined candidate.
#[derive(Debug, Clone)]
pub struct Lead {
    pub source: LeadSource,
    /// Call name (`acme_web.query_param`), for `Call`/`Bundle` leads.
    pub call: String,
    pub package: Option<String>,
    /// The class a reviewer attached. Required: a synthetic pair without a
    /// label proves nothing reportable.
    pub class: Option<String>,
    pub language: Option<String>,
    pub url: Option<String>,
    /// `pair` leads: the two files.
    pub positive: Option<PathBuf>,
    pub negative: Option<PathBuf>,
}

/// Parse a leads file. Blank lines and `#` comments are skipped.
///
/// Errors name the line: a lead that silently disappears is a candidate nobody
/// reviews.
pub fn parse_leads(text: &str) -> Result<Vec<Lead>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let kind = kind.to_ascii_lowercase();
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for field in parts {
            let Some((key, value)) = field.split_once('=') else {
                return Err(format!(
                    "line {line_no}: expected `key=value`, found `{field}`"
                ));
            };
            fields.insert(key.to_ascii_lowercase(), value.to_string());
        }
        let take = |key: &str| fields.get(key).cloned();
        let lead = match kind.as_str() {
            "lead" | "call" => Lead {
                source: LeadSource::Call,
                call: take("call").ok_or_else(|| format!("line {line_no}: missing `call=`"))?,
                package: take("package"),
                class: take("class"),
                language: take("lang").or_else(|| take("language")),
                url: take("url"),
                positive: None,
                negative: None,
            },
            "pair" | "fix" => Lead {
                source: LeadSource::Pair,
                call: take("call").unwrap_or_default(),
                package: take("package"),
                class: take("class"),
                language: take("lang").or_else(|| take("language")),
                url: take("url"),
                positive: Some(PathBuf::from(
                    take("positive")
                        .ok_or_else(|| format!("line {line_no}: missing `positive=`"))?,
                )),
                negative: Some(PathBuf::from(
                    take("negative")
                        .ok_or_else(|| format!("line {line_no}: missing `negative=`"))?,
                )),
            },
            other => {
                return Err(format!(
                    "line {line_no}: unknown lead kind `{other}` (lead, pair)"
                ))
            }
        };
        out.push(lead);
    }
    Ok(out)
}

/// Turn every sink a bundle ships into a lead.
///
/// Re-teaching what a pack already knows is how the corpus and the pack
/// disagree loudly: an accepted lead means the corpus can prove it, a rejected
/// one means the shipped fact's shape does not reproduce.
#[must_use]
pub fn leads_from_bundle(loaded: &crate::format::LoadedBundle) -> Vec<Lead> {
    let mut out = Vec::new();
    let mut seen: std::collections::BTreeSet<(String, Option<String>)> = Default::default();
    for entry in &loaded.learned_facts {
        let (call, package) = match entry {
            LearnedFactEntry::Sink { call, package, .. }
            | LearnedFactEntry::LanguageSinkSlots { call, package, .. } => {
                (call.clone(), package.clone())
            }
            // Older/neutral sinks carry no package scope of their own.
            LearnedFactEntry::LanguageSink { call, .. } => (call.clone(), None),
            _ => continue,
        };
        if seen.insert((call.clone(), package.clone())) {
            out.push(Lead {
                source: LeadSource::Bundle,
                call,
                package,
                class: None,
                language: None,
                url: None,
                positive: None,
                negative: None,
            });
        }
    }
    out
}

/// Tables for a synthesized/extracted pair: every language, plus the default
/// pack, so a lead in any supported language is judged under the vocabulary a
/// consumer actually scans with.
pub(super) fn all_ext_tables() -> (TaintConfig, FactTable) {
    let all_extensions: Vec<&str> = frensense_lang::all_specs()
        .flat_map(|s| s.extensions().iter().copied())
        .collect();
    tables_from_exts_with_pack(
        all_extensions,
        crate::format::default_pack().learned_facts.as_slice(),
    )
}
