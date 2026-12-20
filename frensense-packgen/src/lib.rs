// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The default-pack generator (Phase 6.3a).
//!
//! Owns the vocabularies the committed `assets/frensense-default.frc` is
//! built from: the language-agnostic bootstrap tables (`data`, moved
//! here from the bundler) and the per-language provider vocabularies
//! (`vocab`, moved here from `frensense-lang` in 6.3b-6.3d, together
//! with the vocabulary types and derivations in `role_map`). The
//! bundler embeds the committed asset via `include_bytes!` and only
//! parses it; this crate is its sole generator, and `packgen --check`
//! (plus the drift test here) keeps the asset from going stale.
//!
//! The pack is now the sole source of provider vocabulary: emission is
//! fully static, and `frensense-lang` keeps only mechanism (grammar,
//! node classification, the severity ladder/tag). Scan-time readers
//! (e.g. the lowering harness's route detection) get their vocabulary
//! from the installed
//! [`FactTable`](frensense_engine::analysis::taint::facts::FactTable)
//! sections, never from lang.
//!
//! Emission order is the install order `apply_language_entries` expects
//! and must never change without regenerating the asset: the
//! language-agnostic entries first, then one language-keyed section per
//! registered spec, sorted by language name for byte-determinism.

mod data;
mod pack_bundle;
mod role_map;
mod store_hints;

pub use pack_bundle::build_default_bundle;
mod vocab;

use frensense_engine::analysis::taint::facts::{
    AllocCapacity, GuardBypassFact, HintKind, LearnedFactEntry, SchemaPolicyFact,
};
use frensense_engine::checks::memory_summary::CapacitySpec;

fn owned(vals: &[&str]) -> Vec<String> {
    vals.iter().map(|s| (*s).to_string()).collect()
}

/// The default pack's entries, generated from lang's bootstrap tables.
/// Deterministic (static iteration order) so the committed asset and the
/// drift test agree byte-for-byte.
pub fn default_pack_entries() -> Vec<LearnedFactEntry> {
    let mut entries = vec![
        LearnedFactEntry::GuardBypass(GuardBypassFact {
            containment_callees: owned(data::BOOTSTRAP_CONTAINMENT_CALLEES),
            credential_sinks: owned(data::BOOTSTRAP_CREDENTIAL_SINKS),
            credential_params: owned(data::BOOTSTRAP_CREDENTIAL_PARAMS),
        }),
        LearnedFactEntry::SchemaPolicy(SchemaPolicyFact {
            builders: owned(data::BOOTSTRAP_SCHEMA_BUILDERS),
            enforcers: owned(data::BOOTSTRAP_SCHEMA_ENFORCERS),
            bound_keywords: owned(data::BOOTSTRAP_SCHEMA_KEYWORDS),
        }),
        LearnedFactEntry::SuspiciousHashWrappers {
            calls: owned(data::BOOTSTRAP_SUSPICIOUS_HASH_WRAPPERS),
        },
    ];
    // Hint vocabularies: one entry per table, kind-keyed.
    for (kind, hints) in [
        (HintKind::UrlParam, data::BOOTSTRAP_URL_PARAM_HINTS),
        (HintKind::UrlArg, data::BOOTSTRAP_URL_ARG_HINTS),
        (HintKind::UrlLiteral, data::BOOTSTRAP_URL_LITERAL_HINTS),
        (
            HintKind::SecurityContext,
            data::BOOTSTRAP_SECURITY_CONTEXT_HINTS,
        ),
        (HintKind::AuthGuard, data::BOOTSTRAP_AUTH_GUARD_HINTS),
        (HintKind::JwtAlgorithm, data::BOOTSTRAP_JWT_ALGORITHM_HINTS),
        (
            HintKind::CredentialContext,
            data::BOOTSTRAP_CREDENTIAL_CONTEXT_HINTS,
        ),
        (HintKind::KdfReceiver, data::BOOTSTRAP_KDF_RECEIVER_HINTS),
        (
            HintKind::PreparedStatementPrefix,
            data::BOOTSTRAP_PREPARED_STATEMENT_PREFIXES,
        ),
        (
            HintKind::WeakHashDisclaimer,
            data::BOOTSTRAP_WEAK_HASH_DISCLAIMERS,
        ),
    ] {
        entries.push(LearnedFactEntry::Hints {
            kind,
            values: owned(hints),
        });
    }
    // Rule tables: weak hash, insecure config, key size.
    for rule in data::BOOTSTRAP_WEAK_HASH_RULES.iter() {
        entries.push(LearnedFactEntry::WeakPrimitiveRule {
            rule_id: rule.rule_id.clone(),
            selector_calls: rule.selector_calls.clone(),
            bare_calls: rule.bare_calls.clone(),
            selector_slot: rule.selector_slot,
            weak_selectors: rule.weak_selectors.clone(),
            requires_credential_context: rule.requires_credential_context,
            severity: rule.severity.clone(),
            message: rule.message.clone(),
        });
    }
    for rule in vocab::randomness::weak_random_rules().iter() {
        entries.push(LearnedFactEntry::WeakPrimitiveRule {
            rule_id: rule.rule_id.clone(),
            selector_calls: rule.selector_calls.clone(),
            bare_calls: rule.bare_calls.clone(),
            selector_slot: rule.selector_slot,
            weak_selectors: rule.weak_selectors.clone(),
            requires_credential_context: rule.requires_credential_context,
            severity: rule.severity.clone(),
            message: rule.message.clone(),
        });
    }
    for rule in data::BOOTSTRAP_INSECURE_CONFIG_SELECTORS.iter() {
        entries.push(LearnedFactEntry::InsecureConfigRule {
            prefix: rule.prefix.clone(),
            selectors: rule.selectors.clone(),
            rule_id: rule.rule_id.clone(),
            severity: rule.severity.clone(),
            message: rule.message.clone(),
        });
    }
    for rule in data::BOOTSTRAP_KEY_SIZE_RULES.iter() {
        entries.push(LearnedFactEntry::KeySizeRule {
            rule_id: rule.rule_id.clone(),
            call: rule.call.clone(),
            slot: rule.slot,
            min_bits: rule.min_bits,
            kind: rule.kind.clone(),
            severity: rule.severity.clone(),
            message: rule.message.clone(),
        });
    }
    for rule in data::BOOTSTRAP_INTEGER_OVERFLOW_RULES.iter() {
        entries.push(LearnedFactEntry::IntegerOverflowRule {
            rule: rule.rule_id.clone(),
            wrap_threshold: rule.wrap_threshold,
            severity: rule.severity.clone(),
            message: rule.message.clone(),
        });
    }
    // Buffer builtins: the spatial checker's dest/src/len vocabulary.
    for b in data::BOOTSTRAP_BUFFER_BUILTINS.iter() {
        entries.push(LearnedFactEntry::BufferBuiltin {
            name: b.name.clone(),
            dst_arg: b.dst_arg,
            src_arg: b.src_arg,
            len_arg: b.len_arg,
        });
    }
    // Same capacity mapping as `MemorySummaryRegistry::from_vocabulary`, so
    // the contract entries produce identical summaries when layered over
    // the spec-seeded vocabulary.
    for f in data::BOOTSTRAP_MEMORY_FUNCS.iter() {
        entries.push(LearnedFactEntry::MemoryContract {
            name: f.name.to_string(),
            returns_fresh: f.returns_fresh,
            return_capacity: match f.capacity {
                AllocCapacity::Unknown => CapacitySpec::Unknown,
                AllocCapacity::Param(n) => CapacitySpec::Param(n),
                AllocCapacity::ParamProduct(a, b) => CapacitySpec::ParamProduct(a, b),
            },
            consumes_params: f.consumes_params.to_vec(),
        });
    }
    // Phase 6.5: the seven structural vocabularies, formerly the bare
    // spec seed's only content (guard denylist via the per-pattern
    // variant bundles already use, the rest one entry per table).
    for pattern in data::BOOTSTRAP_GUARD_DENYLIST {
        entries.push(LearnedFactEntry::GuardDenylistPattern {
            pattern: (*pattern).to_string(),
        });
    }
    entries.push(LearnedFactEntry::StackAllocators {
        values: owned(data::BOOTSTRAP_STACK_ALLOCATORS),
    });
    entries.push(LearnedFactEntry::CollectionConstructors {
        values: owned(data::BOOTSTRAP_COLLECTION_CONSTRUCTORS),
    });
    entries.push(LearnedFactEntry::SchemaDescribeMethods {
        values: owned(data::BOOTSTRAP_SCHEMA_DESCRIBE_METHODS),
    });
    entries.push(LearnedFactEntry::NullTokens {
        values: owned(data::BOOTSTRAP_NULL_TOKENS),
    });
    entries.push(LearnedFactEntry::SessionAccessors {
        values: owned(data::BOOTSTRAP_SESSION_ACCESSORS),
    });
    entries.push(LearnedFactEntry::ReceiverParams {
        values: owned(data::BOOTSTRAP_RECEIVER_PARAMS),
    });
    // Phase 6.2: one language-keyed section per language, installed by
    // `apply_language_entries` filtered to the scan's languages (the
    // language-agnostic variants above stay shared). Sorted by language
    // name for byte-determinism. Phase 6.3c: every language emits from
    // the generator's static vocabulary; 6.3d deleted lang's provider
    // bodies, so this static path is the only path.
    for v in vocab::all_vocab() {
        entries.extend(vocab::entries_for_static(v));
    }
    entries
}

/// [`default_pack_entries`] encoded alone as raw bytes.
///
/// Engine tests use this to merge the real pack across the
/// engine<->bundler dev-dependency cycle: only `Vec<u8>` crosses the
/// cycle, never engine-typed values (which would hit duplicate crate
/// units), and the engine decodes with its own `LearnedFactEntry` serde
/// impls from the same source (Phase 6.1).
pub fn default_pack_entry_bytes() -> Vec<u8> {
    bincode::serialize(&default_pack_entries())
        .unwrap_or_else(|e| panic!("default pack entries serialization failed: {e}"))
}

#[cfg(test)]
mod tests;
