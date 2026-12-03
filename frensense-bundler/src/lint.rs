// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Corpus lint: refuses families that would teach the engine the wrong thing.
//!
//! The replay gate proves that a *fact* separates a family's own pair. It
//! cannot tell whether the pair itself is trustworthy: mislabeled, copied,
//! duplicated, missing provenance, or only passing because the negative uses a
//! meaningless guard. This module checks those properties before the bundler
//! runs, so unattended authors (human or agent) cannot add a bad family
//! quietly.
//!
//! The lint reads the `[frensense]` block of every positive and checks it
//! against a class registry (`bug_classes.json`), the file layout, provenance,
//! cross-family diversity and, optionally, the family's *purpose* against what
//! the bare engine actually does with it - including whether the replay gate
//! would publish any fact from the family at all, with the reason it would
//! not, so a family that teaches nothing cannot pass lint silently.
//!
//! It walks the corpus with the same naming rules as
//! `extract::group_families` and shares the canonical `[frensense]` block
//! parser and key registry with extraction.
//!
mod advisory;
mod corpus;
mod diversity;
mod model;
mod output;
mod run;
mod similarity;
mod validation;
mod verdict;

use crate::extract::corpus_block::CORPUS_METADATA_KEYS;

pub use corpus::declared_class_ids;
pub use model::{Advisory, ClassDef, FamilyRow, Issue, Level, Options, Report};
pub use output::{cli, coverage_table, render_text};
pub use run::run;
pub use similarity::ENGINE_CLASS_IDS;

/// Metadata keys the lint recognises. Anything else inside a `[frensense]`
/// block is reported (a typo such as `serverity` is otherwise silently lost).
pub const KNOWN_KEYS: &[&str] = CORPUS_METADATA_KEYS;
use advisory::{advisory_ids, load_advisories};
use corpus::{classify, find_registry, lang_of, load_registry, walk, FamilyGroup, Kind, Variant};
use diversity::{check_cross_family, FamilyEvidence};
use similarity::{
    call_set, canonical_cwe, edit_distance, jaccard, nearest_engine_class, shingles, skeleton,
    tokens,
};
pub(crate) use validation::UBIQUITOUS_SANITIZERS;
use validation::{lint_metadata, Ctx, GENERIC_VERBS, SYNTHETIC_PREFIXES};
use verdict::{bare_engine_verdicts, Verdict};

#[cfg(test)]
#[path = "lint_advisory_tests.rs"]
mod advisory_tests;
#[cfg(test)]
#[path = "lint_tests.rs"]
mod tests;
