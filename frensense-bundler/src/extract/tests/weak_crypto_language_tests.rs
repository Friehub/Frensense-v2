// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! A learned weak-crypto rule is scoped to the language its family was
//! written in. `fast_hash` exists in Python and TypeScript; a rule taught
//! from one must not fire on the other.

use super::prelude::*;

fn builtin() -> (TaintConfig, FactTable) {
    let all_extensions: Vec<&str> = frensense_lang::all_specs()
        .flat_map(|s| s.extensions().iter().copied())
        .collect();
    tables_from_exts_with_pack(
        all_extensions,
        crate::format::default_pack().learned_facts.as_slice(),
    )
}

/// A Python family whose twins differ only in a literal selector argument.
fn selector_family(class: &str) -> Family {
    Family {
        id: "selector".to_string(),
        positives: vec![(
            "selector_positive.py".to_string(),
            "from acme import run\nrun(host=\"0.0.0.0\")\n".to_string(),
            "py".to_string(),
        )],
        negatives: vec![(
            "selector_negative.py".to_string(),
            "from acme import run\nrun(host=\"127.0.0.1\")\n".to_string(),
            "py".to_string(),
        )],
        declared_check_call: Some("run".to_string()),
        metadata: FamilyMetadata {
            class: Some(class.to_string()),
            ..FamilyMetadata::default()
        },
    }
}

/// A TypeScript family that declares its weak call (`weak-call:`).
fn declared_family() -> Family {
    Family {
        id: "hash".to_string(),
        positives: vec![(
            "hash_positive.ts".to_string(),
            "export function h(pw: string) { return acme_crypto.fast_hash(pw); }\n".to_string(),
            "ts".to_string(),
        )],
        negatives: vec![(
            "hash_negative.ts".to_string(),
            "export function h(pw: string) { return acme_crypto.slow_kdf(pw); }\n".to_string(),
            "ts".to_string(),
        )],
        declared_check_call: None,
        metadata: FamilyMetadata {
            cwe: Some("CWE-327".to_string()),
            weak_calls: vec!["fast_hash".to_string()],
            ..FamilyMetadata::default()
        },
    }
}

fn weak_crypto_languages(candidates: &[Candidate]) -> Vec<Option<String>> {
    candidates
        .iter()
        .filter_map(|c| match c {
            Candidate::WeakCrypto { fact } => Some(fact.language.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_literal_taught_weak_crypto_fact_carries_the_family_language() {
    let (config, table) = builtin();
    let (candidates, _) = propose_with_trace(&selector_family("crypto.weak_hash"), &config, &table);
    assert_eq!(
        weak_crypto_languages(&candidates),
        vec![Some("python".to_string())],
        "a Python family must scope its weak-crypto rule to Python"
    );
}

#[test]
fn a_declared_weak_call_fact_carries_the_family_language() {
    let (config, table) = builtin();
    let (candidates, _) = propose_with_trace(&declared_family(), &config, &table);
    assert_eq!(
        weak_crypto_languages(&candidates),
        vec![Some("typescript".to_string())],
        "a TypeScript family must scope its declared rule to TypeScript"
    );
}
