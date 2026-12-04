// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

#[test]
fn spec_drives_idor_vocabulary() {
    // IDOR finder vocabulary is pack-owned (frensense-packgen's
    // per-language tables), not engine built-ins: the pack says which calls
    // take identity payloads and which top-level keys mark one. Clause
    // wrappers (`where`) are NOT identity keys - a where-wrapped leaf value
    // is a parameterized filter, structurally unprovable as an
    // access-control violation (zero-FP).
    let t = seeded_tables(["ts"]).1;
    for call in [
        "findOne",
        "find",
        "findAll",
        "findOneAndUpdate",
        "findByIdAndUpdate",
        "destroy",
        "count",
        "update",
    ] {
        assert!(
            t.is_idor_finder_sink(call),
            "{call} must be an IDOR finder sink"
        );
    }
    assert!(!t.is_idor_finder_sink("query"));
    assert!(!t.is_idor_finder_sink("eval"));

    for key in ["_id", "id", "owner", "userId", "user"] {
        assert!(t.is_idor_key(key), "{key} must be an identity key");
    }
    assert!(
        !t.is_idor_key("where"),
        "'where' is a clause wrapper, not an identity key"
    );

    // Finder verbs are package-scoped (#242), so the identity keys must ride
    // the scoped signature the walker actually arms with.
    assert!(
        t.sink_signature("findOne").is_none(),
        "findOne must not be a bare sink"
    );
    let sig = t
        .sink_signature_scoped("findOne", Some("mongoose"), Some("ts"))
        .expect("mongoose.findOne must have a scoped signature");
    assert!(
        sig.idor_keys.contains(&"_id".to_string()),
        "mongoose.findOne signature carries the identity keys"
    );
    assert!(
        !sig.idor_keys.iter().any(|k| k == "where"),
        "mongoose.findOne signature must not treat 'where' as identity"
    );
    // A sibling package of the same category resolves the same fact, so the
    // identity gate rides there too.
    let sibling = t
        .sink_signature_scoped("find", Some("redis"), Some("typescript"))
        .expect("a NoSql sibling package must resolve the find fact");
    assert!(
        sibling.idor_keys.contains(&"_id".to_string()),
        "the sibling-package find fact carries the identity keys"
    );
    let query = t
        .sink_signature("query")
        .expect("query must have a signature");
    assert!(
        query.idor_keys.is_empty(),
        "non-finder sinks carry no identity gate"
    );
}

#[test]
fn spec_drives_policy_vocabulary() {
    // Guard/credential/schema/URL/weak-crypto policy vocabulary ships in
    // the default pack (Phase 6.1: the lang `known_*` seeds are gone) and
    // is installed by the production seeding order (`seeded_tables`).
    let t = seeded_tables(["ts"]).1;

    for callee in ["includes", "indexOf", "contains"] {
        assert!(
            t.containment_callees.contains_key(callee),
            "{callee} must be a containment callee"
        );
    }
    for sink in ["hash", "hashPassword", "setSecret"] {
        assert!(
            t.credential_sinks.contains_key(sink),
            "{sink} must be a credential sink"
        );
    }
    // Setters delegate to the framework hasher; the policy question belongs
    // to the hasher, so they are not credential sinks themselves.
    for setter in ["setPassword", "set_password", "hashpw"] {
        assert!(
            !t.credential_sinks.contains_key(setter),
            "{setter} must not be a credential sink"
        );
    }
    assert!(t.credential_params.contains_key("password"));
    for builder in ["number", "int", "float", "bigint"] {
        assert!(
            t.schema_builders.contains_key(builder),
            "{builder} must be a schema builder"
        );
    }
    assert!(t.schema_enforcers.contains("max"));
    assert!(t.schema_keywords.contains_key("maximum"));
    assert!(t.url_param_hints.contains("url"));
    assert!(t.url_arg_hints.contains("allowed"));
    assert!(t.url_literal_hints.contains("http"));
    assert!(t.security_context_hints.contains("security"));

    assert!(
        t.weak_hash_rules
            .iter()
            .any(|r| r.selector_calls.iter().any(|c| c == "createHash")),
        "weak-hash rules must include the createHash selector rule"
    );
    assert!(
        t.key_size_rules
            .iter()
            .any(|r| r.call == "generateKeyPair" && r.min_bits == 2048),
        "key-size rules must include the RSA floor"
    );
    assert!(!t.insecure_config_selectors.is_empty());
    assert!(t.suspicious_hash_wrappers.contains("hashPassword"));

    // The pack provides the whole vocabulary the checks union at
    // evaluation time (rank-tied with the spec seed: nothing else seeds
    // these fields anymore).
    assert!(t.containment_callees.contains_key("includes"));
    assert!(t.weak_hash_rules.len() >= 2);
}
