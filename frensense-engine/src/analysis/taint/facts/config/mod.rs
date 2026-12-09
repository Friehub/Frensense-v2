// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;
use rustc_hash::FxHashMap;

use crate::analysis::taint::config::TaintConfig;

/// Build the (empty) structural seed of a [`FactTable`] for a set of file
/// extensions (the harness/CLI contract's first seeding step: the scan
/// runner feeds it the scanned files' extensions, the fact bundler feeds
/// it a family's extensions).
///
/// Since Phase 6.5 the bare spec seed carries **no data at all**: every
/// table - including the seven structural vocabularies (guard denylist,
/// stack allocators, collection constructors, schema describe methods,
/// null tokens, session accessors, receiver params) - ships in the
/// default pack's language-agnostic entries, which every consumer merges
/// between this seed and the consumer bundle (seeding order: spec ->
/// default pack -> consumer, last-wins). What remains spec-derived is
/// mechanism read directly at scan time (grammar classification, route
/// verbs, the rule registry), never through this seed.
pub fn tables_from_exts<'a>(_exts: impl IntoIterator<Item = &'a str>) -> (TaintConfig, FactTable) {
    (TaintConfig::default(), FactTable::default())
}

/// Production table assembly for a set of extensions: the (empty) spec
/// seed ([`tables_from_exts`]) + the default pack's language-agnostic
/// entries
/// merged at [`Provenance::Spec`], then its language-keyed sections
/// installed for those extensions' languages. This is byte-for-byte the
/// order `build_spec_tables` (scan runner) and `family_tables` (fact
/// bundler) use, exposed so tests can assemble tables that cannot drift
/// from production.
pub fn tables_from_exts_with_pack<'a>(
    exts: impl IntoIterator<Item = &'a str>,
    pack_entries: &[LearnedFactEntry],
) -> (TaintConfig, FactTable) {
    let exts: Vec<&'a str> = exts.into_iter().collect();
    let (mut config, mut facts) = tables_from_exts(exts.iter().copied());
    facts.merge(&fact_table_from_entries_with(
        pack_entries,
        Provenance::Spec,
    ));
    apply_language_entries(
        &mut config,
        &mut facts,
        pack_entries,
        &languages_for_exts(exts.iter().copied()),
    );
    (config, facts)
}

/// The distinct language names for a set of file extensions, in first
/// appearance order - the exact per-spec merge order the seeding pipeline
/// uses. Feed the result to [`apply_language_entries`] so its group merges
/// land in the same order as the seed.
///
/// Language keys are the specs' `fact_language()` keys (see
/// `frensense_lang::spec::LanguageSpec::fact_language`): a container spec
/// (Vue SFC → `typescript`) lands on the vocabulary of its code's
/// language, never a container-language section no bundle fills.
pub fn languages_for_exts<'a>(exts: impl IntoIterator<Item = &'a str>) -> Vec<&'static str> {
    let mut seen: std::collections::BTreeSet<&'static str> = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for ext in exts {
        if let Some(spec) = frensense_lang::spec_for_ext(ext)
            && seen.insert(spec.fact_language())
        {
            out.push(spec.fact_language());
        }
    }
    out
}

// ── Phase 6.2: language-keyed default-pack knowledge ───────────────────────

/// The language key of a language-keyed pack entry, if this variant has
/// one. Language-agnostic bundle variants return `None`.
#[must_use]
pub fn entry_language(e: &LearnedFactEntry) -> Option<&str> {
    match e {
        LearnedFactEntry::LanguageSink { language, .. }
        | LearnedFactEntry::LanguageSinkGlobalOnly { language, .. }
        | LearnedFactEntry::LanguageSinkSlots { language, .. }
        | LearnedFactEntry::LanguageSinkScopedRole { language, .. }
        | LearnedFactEntry::LanguageIdorSink { language, .. }
        | LearnedFactEntry::LanguageSource { language, .. }
        | LearnedFactEntry::LanguageSanitizer { language, .. }
        | LearnedFactEntry::LanguagePropagator { language, .. }
        | LearnedFactEntry::LanguageSessionRoot { language, .. }
        | LearnedFactEntry::LanguageRoutePattern { language, .. }
        | LearnedFactEntry::LanguageHttpClient { language, .. }
        | LearnedFactEntry::LanguageAmbiguousVerbs { language, .. } => Some(language),
        _ => None,
    }
}

/// Every entry a language-keyed learned fact must be written as, one per
/// language in its fact-language group ([`frensense_lang::fact_language_group`]).
///
mod language;

pub use self::language::{apply_language_entries, distribute_fact_language};
