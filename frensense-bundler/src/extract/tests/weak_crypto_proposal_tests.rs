// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! A call name is not evidence about the algorithm behind it.
//!
//! `fast_hash(blob)` as a cache key and `fast_hash(pw)` as a password hash
//! are the same identifier; publishing weak cryptography from the substring
//! "hash" reported every benign use of the first. Only a declared
//! `weak-call:` (or a literal algorithm selector) teaches the fact.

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

fn family(declared: &[&str]) -> Family {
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
            weak_calls: declared.iter().map(|c| (*c).to_string()).collect(),
            ..FamilyMetadata::default()
        },
    }
}

fn weak_crypto_calls(candidates: &[Candidate]) -> Vec<String> {
    candidates
        .iter()
        .filter_map(|c| match c {
            Candidate::WeakCrypto { fact } => Some(fact.call.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_name_containing_hash_is_not_weak_crypto_evidence() {
    let (config, table) = builtin();
    let (candidates, _) = propose_with_trace(&family(&[]), &config, &table);
    assert!(
        weak_crypto_calls(&candidates).is_empty(),
        "a call whose name contains `hash` must not be published as weak crypto: {:?}",
        weak_crypto_calls(&candidates)
    );
}

#[test]
fn a_declared_weak_call_is_taught() {
    let (config, table) = builtin();
    let (candidates, _) = propose_with_trace(&family(&["fast_hash"]), &config, &table);
    assert_eq!(
        weak_crypto_calls(&candidates),
        vec!["fast_hash".to_string()],
        "the author's declaration is the evidence"
    );
}

#[test]
fn a_declared_call_no_positive_makes_teaches_nothing() {
    let (config, table) = builtin();
    let (candidates, _) = propose_with_trace(&family(&["never_called"]), &config, &table);
    assert!(
        weak_crypto_calls(&candidates).is_empty(),
        "a declaration the corpus never exercises proves nothing: {:?}",
        weak_crypto_calls(&candidates)
    );
}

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

#[test]
fn a_literal_diff_outside_a_crypto_class_is_not_weak_crypto() {
    let (config, table) = builtin();
    let (candidates, _) =
        propose_with_trace(&selector_family("net.insecure_bind"), &config, &table);
    assert!(
        weak_crypto_calls(&candidates).is_empty(),
        "`app.run(\"0.0.0.0\")` is a bind address, not a weak algorithm: {:?}",
        weak_crypto_calls(&candidates)
    );
}

#[test]
fn a_crypto_class_literal_diff_is_weak_crypto() {
    let (config, table) = builtin();
    let (candidates, _) = propose_with_trace(&selector_family("crypto.weak_hash"), &config, &table);
    assert_eq!(
        weak_crypto_calls(&candidates),
        vec!["run".to_string()],
        "a crypto-class family teaches the literal selector"
    );
}
