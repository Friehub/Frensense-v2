// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

#[test]
fn test_fact_table_defaults_all_args_dangerous() {
    let t = FactTable::from_config(&cfg());
    let sig = t.sink_signature("query").unwrap();
    assert!(sig.is_dangerous(0));
    assert!(sig.is_dangerous(1));
    assert!(sig.is_dangerous(9));
}

#[test]
fn test_parameterized_query_signature() {
    let mut t = FactTable::from_config(&cfg());
    let mut sig = SinkSignature::with_args("query", &[0]);
    sig.binding_args_safe = true;
    t.sink_signatures.insert("query".into(), sig);

    let s = t.sink_signature("query").unwrap();
    assert!(s.is_dangerous(0), "sql template slot is dangerous");
    assert!(
        !s.is_dangerous(1),
        "params array slot is the safe binding channel"
    );
    assert!(s.is_binding(1));
}

#[test]
fn test_merge_learns_over_builtins() {
    let mut t = FactTable::from_config(&cfg());
    assert!(t.sink_signature("query").unwrap().is_dangerous(1));

    let mut learned = FactTable::default();
    let mut sig = SinkSignature::with_args("query", &[0]);
    sig.binding_args_safe = true;
    learned.sink_signatures.insert("query".into(), sig);
    t.merge(&learned);

    assert!(!t.sink_signature("query").unwrap().is_dangerous(1));
}

#[test]
fn test_sanitizer_fact_lookup() {
    let t = FactTable::from_config(&cfg());
    let f = t.sanitizer_fact("escapeHtml").unwrap();
    assert_eq!(f.kind, "encode");
    assert!(t.sanitizer_fact("exec").is_none());
}

#[test]
fn test_verb_sink_receiver_aware() {
    // The JS spec carries dotted client sinks (got.get, axios.post, ...);
    // their bare verb segments must be receiver-aware, not blanket sinks.
    let t = seeded_tables(["ts"]).1;

    assert!(
        t.verb_sinks.contains("get"),
        "dotted got.get registers verb"
    );
    assert!(t.client_roots.contains("got"), "client root from got.get");

    // Known client root: real SSRF channel, sink.
    assert!(t.is_sink_call("get", Some("got")));
    // Arbitrary Map/receiver root: accessor, NOT a sink.
    assert!(!t.is_sink_call("get", Some("authenticatedUsers")));
    // Bare non-verb sinks still match by name regardless of receiver.
    assert!(t.is_sink_call("gql", Some("anything")));
    // Finder verbs are package-scoped (#242): the same-named method of an
    // unrelated object is not a sink, and only the driver's origin arms it.
    assert!(!t.is_sink_call("findOne", Some("anything")));
    assert!(t.is_sink_call_scoped("findOne", None, Some("mongoose"), Some("ts")));
}

#[test]
fn test_verb_sink_merge_accumulates() {
    let base = seeded_tables(["ts"]).1;
    let mut merged = FactTable::default();
    merged.merge(&base);
    assert!(merged.verb_sinks.contains("post"));
    assert!(merged.client_roots.contains("axios"));
}

#[test]
fn test_last_segment_role_collision_bare_wins() {
    // `decode` (JwtUnsafeDecode) and `msgpack.decode` (UnsafeDeserialize)
    // share a last segment with different roles. The bare entry must keep
    // Validation; a dotted sibling must never silently re-role it.
    let t = seeded_tables(["ts"]).1;
    let sig = t.sink_signature("decode").expect("decode registered");
    assert_eq!(sig.role, crate::analysis::taint::role::SinkRole::Validation);
    // The dotted entry keeps its own role under its full-path key.
    let msgpack = t
        .sink_signature("msgpack.decode")
        .expect("msgpack.decode registered");
    assert_eq!(
        msgpack.role,
        crate::analysis::taint::role::SinkRole::Execution
    );
}

#[test]
fn test_per_slot_signature_inherits_label_role() {
    // Per-slot entries (JS_SINK_SIGNATURES) carry no label of their own;
    // they must inherit the role of the same call's all-args entry.
    let t = seeded_tables(["ts"]).1;
    let query = t.sink_signature("query").expect("query registered");
    assert_eq!(
        query.role,
        crate::analysis::taint::role::SinkRole::Execution
    );
    assert!(
        query.binding_args_safe,
        "parameterized query keeps binding safety"
    );
    let fetch = t.sink_signature("fetch").expect("bare fetch registered");
    assert_eq!(fetch.role, crate::analysis::taint::role::SinkRole::Resource);
}

#[test]
fn test_rust_fetch_single_label() {
    // The Rust spec once declared `fetch` twice (SqlInjection + Ssrf);
    // insertion-order races decided its role. Exactly one label wins now.
    let t = seeded_tables(["rs"]).1;
    let fetch = t.sink_signature("fetch").expect("fetch registered");
    assert_eq!(
        fetch.role,
        crate::analysis::taint::role::SinkRole::Execution
    );
}

#[test]
fn test_receiver_role_disambiguates_dotted_vs_bare() {
    // The JS spec declares dotted KVNamespace.put (StorageWrite) whose
    // last segment collides with the bare HTTP-verb space, and
    // `res.send` (XssReflected) colliding with `Queue.send` (Ssrf).
    // A receiver root matching the dotted entry's declared root must
    // flip the role; an unmatched receiver keeps the bare entry's.
    let t = seeded_tables(["ts"]).1;

    // res.send: receiver `res` matches the dotted root -> XssReflected -> Xss.
    let res_send = t.role_for_call("send", Some("res"));
    assert_eq!(
        res_send,
        Some(crate::analysis::taint::role::SinkRole::Xss),
        "res.send resolves via dotted XssReflected entry"
    );
    // queue.send: receiver `queue` does NOT match `res`'s root, but
    // Queue.send is its own dotted entry with root `Queue` -> Ssrf.
    let queue_send = t.role_for_call("send", Some("Queue"));
    assert_eq!(
        queue_send,
        Some(crate::analysis::taint::role::SinkRole::Resource),
        "Queue.send resolves via dotted Ssrf entry"
    );
    // Unresolvable receiver: falls back to the bare last-segment entry.
    let bare = t.role_for_call("send", None);
    assert!(bare.is_some(), "bare send still a sink");
}

#[test]
fn test_receiver_roles_survive_merge() {
    let base = seeded_tables(["ts"]).1;
    let mut merged = FactTable::default();
    merged.merge(&base);
    let role = merged.role_for_call("put", Some("KVNamespace"));
    assert_eq!(
        role,
        Some(crate::analysis::taint::role::SinkRole::Storage),
        "KVNamespace.put role survives FactTable::merge"
    );
}

#[test]
fn signature_only_sinks_carry_spec_labels() {
    // Sinks declared only in JS_SINK_SIGNATURES used to silently fall back
    // to SinkRole::Other (config.rs inherits the label from the all-args
    // entry, which did not exist for them): `destroy` reported as "other"
    // instead of its query class, pg-promise verbs as "other" instead of
    // SQL. Every sink must resolve a real label.
    // Converted finder verbs (#242) have no universal all-args entry to
    // inherit a role from: the package-scoped slot fact carries its own
    // role/label, so the installed signature is classified instead of
    // resolving to `Other` (which left the finding without a class and
    // unreachable by role-gated sanitizers).
    let t = seeded_tables(["ts"]).1;
    for (call, package, label) in [
        ("findByIdAndUpdate", "mongoose", "nosql"),
        ("findByIdAndDelete", "mongoose", "nosql"),
        ("findOneAndUpdate", "mongoose", "nosql"),
        ("findOneAndDelete", "mongoose", "nosql"),
        ("findOneAndReplace", "mongoose", "nosql"),
        ("count", "mongoose", "nosql"),
        ("update", "mongoose", "nosql"),
        ("count", "mongodb", "nosql"),
        ("update", "mongodb", "nosql"),
        ("destroy", "sequelize", "sql"),
    ] {
        let sig = t
            .sink_signature_scoped(call, Some(package), Some("ts"))
            .unwrap_or_else(|| panic!("{package}.{call} must be a sink"));
        assert!(
            sig.is_dangerous(0),
            "{package}.{call} must keep slot 0 dangerous"
        );
        assert_eq!(
            sig.role,
            crate::analysis::taint::role::SinkRole::Execution,
            "{package}.{call} must keep its own role, not the Other default"
        );
        assert_eq!(
            sig.label.as_deref(),
            Some(label),
            "{package}.{call} must keep its own label"
        );
        assert!(
            t.sink_signature(call).is_none(),
            "{call} must not keep a bare twin"
        );
    }
    for call in ["one", "none"] {
        let sig = t
            .sink_signature(call)
            .unwrap_or_else(|| panic!("{call} must be a sink"));
        assert_eq!(
            sig.role,
            crate::analysis::taint::role::SinkRole::Execution,
            "{call} must carry its SqlInjection label, got {:?}",
            sig.role
        );
    }
}

#[test]
fn generic_promise_verbs_are_not_sinks() {
    // Bare sqlite/pg-promise verb entries (`all`, `any`) matched
    // `Promise.all(...)`/`Promise.any(...)` - ubiquitous, benign JS - as
    // sinks (juice-shop: restoreOverwrittenFilesWithOriginals.ts:26).
    // Until the spec grows an ambiguous-verb + receiver-root vocabulary,
    // these names must not be sinks at all.
    let t = seeded_tables(["ts"]).1;
    assert!(
        !t.is_sink_call("all", Some("Promise")),
        "Promise.all must not be a sink"
    );
    assert!(
        !t.is_sink_call("any", Some("Promise")),
        "Promise.any must not be a sink"
    );
    assert!(
        !t.is_sink_call("all", None),
        "unambiguous bare 'all' stays out of the sink set"
    );
}
