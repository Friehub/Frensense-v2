// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::ClassDef;
use crate::extract::corpus_block::CorpusBlock as Block;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
#[derive(Debug, Deserialize)]
struct Registry {
    class: Vec<ClassDef>,
}

pub(super) fn load_registry(path: &Path) -> Result<BTreeMap<String, ClassDef>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read class registry {}: {e}", path.display()))?;
    let reg: Registry =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let mut out = BTreeMap::new();
    for c in reg.class {
        if out.insert(c.id.clone(), c.clone()).is_some() {
            return Err(format!("duplicate class id in registry: {}", c.id));
        }
    }
    Ok(out)
}

pub(super) fn find_registry(corpus: &Path, explicit: &Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p.clone());
    }
    let mut candidates = vec![corpus.join("bug_classes.json")];
    if let Some(parent) = corpus.parent() {
        candidates.push(parent.join("bug_classes.json"));
    }
    candidates.into_iter().find(|c| c.is_file()).ok_or_else(|| {
        "no class registry found: pass --classes <bug_classes.json> or put it next to the corpus"
            .to_string()
    })
}

// ---------------------------------------------------------------------------
// File model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Positive,
    Negative,
    HeldoutPositive,
    HeldoutNegative,
}

pub(super) struct Variant {
    pub(super) rel: String,
    pub(super) ext: String,
    pub(super) kind: Kind,
    pub(super) source: String,
    pub(super) block: Option<Block>,
    /// 1-based line of a `[frensense]` marker found anywhere in the file.
    pub(super) marker_line: Option<usize>,
}

pub(super) fn classify(name: &str) -> Option<(String, Kind)> {
    let (i, positive) = if let Some(i) = name.find("_positive") {
        (i, true)
    } else if let Some(i) = name.find("_negative") {
        (i, false)
    } else {
        return None;
    };
    let stem = &name[..i];
    if let Some(base) = stem.strip_suffix("_heldout") {
        let kind = if positive {
            Kind::HeldoutPositive
        } else {
            Kind::HeldoutNegative
        };
        return Some((base.to_string(), kind));
    }
    Some((
        stem.to_string(),
        if positive {
            Kind::Positive
        } else {
            Kind::Negative
        },
    ))
}

pub(super) fn walk(corpus: &Path) -> Result<Vec<PathBuf>, String> {
    let mut stack = vec![corpus.to_path_buf()];
    let mut out = Vec::new();
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

pub(super) fn lang_of(ext: &str) -> String {
    frensense_lang::spec_for_ext(ext)
        .map(|s| s.name().to_string())
        .unwrap_or_else(|| ext.to_string())
}

pub(super) struct FamilyGroup {
    pub(super) stem: String,
    pub(super) lang: String,
    pub(super) variants: Vec<Variant>,
}

impl FamilyGroup {
    pub(super) fn of(&self, kind: Kind) -> Vec<&Variant> {
        self.variants.iter().filter(|v| v.kind == kind).collect()
    }
}

/// The class ids the corpus's registry declares, or `None` when no registry can
/// be found next to it.
///
/// Lint itself refuses a corpus without a registry, because checking a corpus
/// against the bug taxonomy is its job. A *build* only needs to validate the
/// declarations it reads, and corpora predating the registry requirement must
/// keep building, so a missing registry means "nothing to check against"
/// rather than "broken corpus".
pub fn declared_class_ids(
    corpus: &Path,
    classes: Option<&Path>,
) -> Result<Option<std::collections::BTreeSet<String>>, String> {
    let classes = classes.map(PathBuf::from);
    let Ok(path) = find_registry(corpus, &classes) else {
        return Ok(None);
    };
    let registry = load_registry(&path)?;
    Ok(Some(registry.keys().cloned().collect()))
}
