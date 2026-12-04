// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::super::legacy::LearnedFactEntryV5;
use super::legacy::{V4Pattern, V4Payload};
use super::*;
use frensense_engine::analysis::taint::facts::{AuthoredPolicyEntry, LearnedFactEntry};

use crate::format::{write_bundle, BundleHeader, BUNDLE_MAGIC};
use frensense_engine::analysis::taint::facts::{PolicyFact, PolicyScope};

/// Hand-craft an `.frc` envelope around `payload` at a chosen version.
///
/// The header shape follows the version (4 fields at v6, 7 at v7) so the
/// *reader's* branching is what the test exercises, and the version field
/// is then patched so a `BUNDLE_VERSION + 1` envelope really is newer than
/// anything this build knows.
fn raw_bundle(version: u32, payload: &[u8]) -> Vec<u8> {
    if version < crate::format::BUNDLE_VERSION {
        return crate::format::frc::write_legacy_envelope(version, payload);
    }
    let mut header = BundleHeader::current(0, *blake3::hash(payload).as_bytes());
    // Stamp the *requested* version, not the current one. When the caller
    // asks for "newer than this engine knows", `current()` would stamp
    // `BUNDLE_VERSION` and the gate would never fire.
    header.version = version;
    assert_eq!(header.magic, *BUNDLE_MAGIC);
    let header_bytes = bincode::serialize(&header).expect("header serializes");
    let mut bytes = (header_bytes.len() as u32).to_le_bytes().to_vec();
    bytes.extend_from_slice(&header_bytes);
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn test_bundle_version_check() {
    let bytes = vec![b'F', b'R', b'C', b'1'];
    assert!(load_bundle(&bytes).is_err());
}

/// v4 bundles keep loading, with no policy_pack and
/// no `rules` join (the field postdates the v4 shape).
#[test]
fn v4_bundle_loads_with_empty_policy_pack() {
    let payload = bincode::serialize(&V4Payload {
        patterns: vec![V4Pattern {
            id: "family-a".to_string(),
            observation: None,
            impact: None,
            improvement: None,
            cwe: None,
            cvss: None,
            owasp: None,
            severity: None,
        }],
        learned_facts: vec![],
    })
    .expect("v4 payload serializes");
    let bytes = raw_bundle(4, &payload);
    let loaded = load_bundle(&bytes).expect("v4 bundle loads");
    assert_eq!(loaded.patterns.len(), 1);
    assert_eq!(loaded.patterns[0].id, "family-a");
    assert!(
        loaded.patterns[0].rules.is_empty(),
        "v4 bundles predate the rules join"
    );
    assert!(loaded.learned_facts.is_empty());
    assert!(loaded.policy_pack.is_empty());
}

/// v5 bundle loading backward compatibility.
#[test]
fn v5_bundle_loads_and_converts_cleanly() {
    let payload = bincode::serialize(&BundlePayloadV5 {
        patterns: vec![],
        learned_facts: vec![LearnedFactEntryV5::Sink {
            call: "query".to_string(),
            dangerous_args: std::collections::BTreeSet::new(),
            binding_args_safe: false,
        }],
        policy_pack: vec![AuthoredPolicyEntry::Policy(PolicyFact {
            rule: "authored_guard_rule".to_string(),
            when_call: "checkout".to_string(),
            require: vec![],
            scope: PolicyScope::Function,
            message: "author-declared advisory".to_string(),
            severity: "critical".to_string(),
            package: None,
        })],
    })
    .expect("v5 payload serializes");
    let bytes = raw_bundle(5, &payload);
    let loaded = load_bundle(&bytes).expect("v5 bundle loads");
    assert_eq!(loaded.policy_pack.len(), 1);
    assert_eq!(loaded.learned_facts.len(), 1);
    let LearnedFactEntry::Sink { call, package, .. } = &loaded.learned_facts[0] else {
        panic!("expected Sink entry: {:?}", loaded.learned_facts);
    };
    assert_eq!(call, "query");
    assert_eq!(*package, None, "v5 facts convert with package: None");
}

/// A payload round-trip preserves package metadata and policy pack.
#[test]
fn payload_round_trip_preserves_package_and_policy_pack() {
    let payload = BundlePayload {
        patterns: vec![],
        learned_facts: vec![LearnedFactEntry::Sink {
            call: "query".to_string(),
            package: Some("pg".to_string()),
            dangerous_args: std::collections::BTreeSet::new(),
            binding_args_safe: true,
        }],
        policy_pack: vec![AuthoredPolicyEntry::Policy(PolicyFact {
            rule: "authored_guard_rule".to_string(),
            when_call: "checkout".to_string(),
            require: vec![],
            scope: PolicyScope::Function,
            message: "author-declared advisory".to_string(),
            severity: "critical".to_string(),
            package: Some("checkout-lib".to_string()),
        })],
        sanitizer_scopes: Vec::new(),
        policy_meta: Vec::new(),
        sanitizer_args: Vec::new(),
        sink_base_kinds: vec![SinkBaseKindScope::new(
            "innerHTML",
            None,
            vec!["querySelector".to_string()],
        )],
        sink_roles: vec![
            SinkRoleScope::new("rawQuery", None, "execution").with_label(Some("sql".to_string()))
        ],
    };
    // `write_bundle` always stamps the current envelope version, so the
    // payload must be the current layout.
    let bytes = write_bundle(&payload, 0).expect("write");
    let loaded = load_bundle(&bytes).expect("bundle loads");
    assert_eq!(loaded.header.version, crate::format::BUNDLE_VERSION);
    assert_eq!(loaded.learned_facts.len(), 1);
    let LearnedFactEntry::Sink {
        call,
        package,
        binding_args_safe,
        ..
    } = &loaded.learned_facts[0]
    else {
        panic!("expected Sink entry: {:?}", loaded.learned_facts);
    };
    assert_eq!(call, "query");
    assert_eq!(*package, Some("pg".to_string()));
    assert!(*binding_args_safe);
    assert_eq!(loaded.policy_pack.len(), 1);
    // The base-kind hint rides in its own table (v10+) because no entry
    // variant carries the engine's `SinkSignature::base_kinds`.
    assert_eq!(loaded.sink_base_kinds.len(), 1);
    assert_eq!(loaded.sink_base_kinds[0].call, "innerHTML");
    assert_eq!(
        loaded.sink_base_kinds[0].kinds,
        ["querySelector".to_string()]
    );
}

/// The envelope gate rejects newer-than-known bundle versions with a clean error.
#[test]
fn newer_bundle_version_rejected_with_clean_error() {
    let payload = bincode::serialize(&BundlePayloadV6 {
        patterns: vec![],
        learned_facts: vec![],
        policy_pack: vec![],
    })
    .expect("v6 payload serializes");
    let bytes = raw_bundle(crate::format::BUNDLE_VERSION + 1, &payload);
    let err = load_bundle(&bytes).expect_err("newer version must fail");
    assert!(err.contains("Unsupported bundle version"), "{err}");
    assert!(
        err.contains(&format!(
            "this engine supports up to {}",
            crate::format::BUNDLE_VERSION
        )),
        "{err}"
    );
}

fn scope(call: &str) -> SanitizerScope {
    SanitizerScope {
        call: call.to_string(),
        package: None,
        classes: vec!["inj.sql".to_string()],
        family: Some("family-a".to_string()),
    }
}

fn sanitizer(call: &str) -> LearnedFactEntry {
    LearnedFactEntry::Sanitizer {
        call: call.to_string(),
        package: None,
        kind: "allowlist".to_string(),
        guard_style: true,
    }
}

/// A v8 payload still loads: it predates the argument-slot table, so the
/// scope resolves with the legacy "all arguments" reading rather than
/// being dropped (a dropped scope would re-open cross-class cutting).
#[test]
fn v8_bundle_loads_without_argument_slots() {
    let payload = bincode::serialize(&BundlePayloadV8 {
        patterns: vec![],
        learned_facts: vec![sanitizer("check")],
        policy_pack: vec![],
        sanitizer_scopes: vec![scope("check")],
        policy_meta: vec![],
    })
    .expect("v8 payload serializes");
    let mut header = BundleHeader::current(0, *blake3::hash(&payload).as_bytes());
    header.version = 8;
    let header_bytes = bincode::serialize(&header).expect("header serializes");
    let mut bytes = (header_bytes.len() as u32).to_le_bytes().to_vec();
    bytes.extend_from_slice(&header_bytes);
    bytes.extend_from_slice(&payload);

    let loaded = load_bundle(&bytes).expect("v8 bundle loads");
    assert_eq!(loaded.header.version, 8);
    assert!(loaded.sanitizer_args.is_empty());
    let scopes = loaded.effective_sanitizer_scopes();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].call, "check");
    assert_eq!(scopes[0].classes.to_vec(), vec!["inj.sql".to_string()]);
    assert!(scopes[0].args.is_empty(), "v8 bundles carry no slots");
}

/// The v9 payload round-trips the argument-slot table, and the scope view
/// joins it with the class scope.
#[test]
fn v9_round_trip_preserves_sanitizer_args() {
    let payload = BundlePayload {
        patterns: vec![],
        learned_facts: vec![sanitizer("check")],
        policy_pack: vec![],
        sanitizer_scopes: vec![scope("check")],
        policy_meta: vec![],
        sanitizer_args: vec![SanitizerArgScope {
            call: "check".to_string(),
            package: None,
            args: vec![1],
        }],
        sink_base_kinds: Vec::new(),
        sink_roles: Vec::new(),
    };
    let bytes = write_bundle(&payload, 0).expect("write");
    let loaded = load_bundle(&bytes).expect("bundle loads");
    assert_eq!(loaded.header.version, crate::format::BUNDLE_VERSION);
    let scopes = loaded.effective_sanitizer_scopes();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].args.to_vec(), vec![1usize]);
    assert_eq!(scopes[0].classes.to_vec(), vec!["inj.sql".to_string()]);
    assert_eq!(scopes[0].family, Some("family-a"));
}
