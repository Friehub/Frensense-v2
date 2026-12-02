// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

use crate::analysis::taint::config::TaintConfig;

fn cfg() -> TaintConfig {
    TaintConfig {
        sources: ["req.body".to_string()].into_iter().collect(),
        sinks: ["query".to_string(), "exec".to_string()]
            .into_iter()
            .collect(),
        sanitizers: ["escapeHtml".to_string()].into_iter().collect(),
    }
}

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

/// Phase 2.3: finding identities the bundle advisory join
/// (`BundlePattern::rules`) relies on.
#[test]
fn finding_identities_cover_joinable_entries() {
    assert_eq!(
        LearnedFactEntry::Sink {
            call: "query".to_string(),
            package: None,
            dangerous_args: Default::default(),
            binding_args_safe: false,
        }
        .finding_identities(),
        vec!["query"]
    );
    assert_eq!(
        LearnedFactEntry::LanguageSinkSlots {
            language: "typescript".to_string(),
            call: "query".to_string(),
            package: None,
            dangerous_args: Default::default(),
            binding_args_safe: false,
        }
        .finding_identities(),
        vec!["query"]
    );
    assert_eq!(
        LearnedFactEntry::Policy {
            rule: "policy_checkout".to_string(),
            when_call: "checkout".to_string(),
            require: vec![],
            scope: PolicyScope::Function,
            message: String::new(),
            severity: String::new(),
        }
        .finding_identities(),
        vec!["policy_checkout"]
    );
    // Entries whose findings use engine-internal rule ids contribute none.
    assert!(
        LearnedFactEntry::Allocator {
            name: "my_alloc".to_string()
        }
        .finding_identities()
        .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Phase 5.3: provenance-ordered merge (Spec < Authored < Learned)
// ---------------------------------------------------------------------------

fn check(rule: &str, call: &str, msg: &str) -> LearnedCheckFact {
    LearnedCheckFact {
        rule: rule.into(),
        call: call.into(),
        message: msg.into(),
        severity: "warning".into(),
        unless_guard: None,
        unless_range_check: None,
    }
}

fn policy(rule: &str, when: &str, msg: &str) -> PolicyFact {
    PolicyFact {
        package: None,
        rule: rule.into(),
        when_call: when.into(),
        require: vec![],
        scope: PolicyScope::Function,
        message: msg.into(),
        severity: "warning".into(),
    }
}

fn iorule(rule: &str, msg: &str) -> IntegerOverflowRule {
    IntegerOverflowRule {
        rule_id: rule.into(),
        wrap_threshold: u64::MAX as u128,
        severity: "warning".into(),
        message: msg.into(),
        unbounded_product: false,
    }
}

/// Acceptance (Phase 5.3): merging in either direction yields the same
/// higher-ranked (Learned) entry for every provenance-tracked table - the
/// result no longer depends on which table was seeded first.
#[test]
fn provenance_ordered_merge_is_order_independent() {
    let mut spec_side = FactTable::default();
    spec_side
        .learned_checks
        .push((check("r1", "f", "spec"), Provenance::Spec));
    spec_side
        .policy_facts
        .push((policy("p1", "g", "spec"), Provenance::Spec));
    spec_side
        .integer_overflow_rules
        .push((iorule("io1", "spec"), Provenance::Spec));
    spec_side
        .containment_callees
        .insert("f".into(), Provenance::Spec);

    let mut learned_side = FactTable::default();
    learned_side
        .learned_checks
        .push((check("r1", "f", "learned"), Provenance::Learned));
    learned_side
        .policy_facts
        .push((policy("p1", "g", "learned"), Provenance::Learned));
    learned_side
        .integer_overflow_rules
        .push((iorule("io1", "learned"), Provenance::Learned));
    learned_side
        .containment_callees
        .insert("f".into(), Provenance::Learned);

    let mut a = spec_side.clone();
    a.merge(&learned_side);
    let mut b = learned_side.clone();
    b.merge(&spec_side);

    for t in [&a, &b] {
        assert_eq!(t.learned_checks.len(), 1);
        assert_eq!(t.learned_checks[0].0.message, "learned");
        assert_eq!(t.learned_checks[0].1, Provenance::Learned);
        assert_eq!(t.policy_facts.len(), 1);
        assert_eq!(t.policy_facts[0].0.message, "learned");
        assert_eq!(t.policy_facts[0].1, Provenance::Learned);
        assert_eq!(t.integer_overflow_rules.len(), 1);
        assert_eq!(t.integer_overflow_rules[0].0.message, "learned");
        assert_eq!(t.integer_overflow_rules[0].1, Provenance::Learned);
        assert_eq!(t.containment_callees.get("f"), Some(&Provenance::Learned));
    }
}

/// Acceptance (Phase 5.3): a lower-ranked incoming entry never overrides a
/// higher-ranked existing one (today's first-wins never overrode either -
/// the rank rule generalizes it to be tier-aware).
#[test]
fn lower_ranked_incoming_never_overrides() {
    let mut learned = FactTable::default();
    learned
        .learned_checks
        .push((check("r1", "f", "learned"), Provenance::Learned));
    learned
        .policy_facts
        .push((policy("p1", "g", "learned"), Provenance::Learned));
    learned
        .integer_overflow_rules
        .push((iorule("io1", "learned"), Provenance::Learned));
    learned
        .containment_callees
        .insert("f".into(), Provenance::Learned);

    let mut spec = FactTable::default();
    spec.learned_checks
        .push((check("r1", "f", "spec"), Provenance::Spec));
    spec.policy_facts
        .push((policy("p1", "g", "spec"), Provenance::Spec));
    spec.integer_overflow_rules
        .push((iorule("io1", "spec"), Provenance::Spec));
    spec.containment_callees
        .insert("f".into(), Provenance::Spec);

    learned.merge(&spec);
    assert_eq!(learned.learned_checks[0].0.message, "learned");
    assert_eq!(learned.policy_facts[0].0.message, "learned");
    assert_eq!(learned.integer_overflow_rules[0].0.message, "learned");
    assert_eq!(
        learned.containment_callees.get("f"),
        Some(&Provenance::Learned)
    );
}

/// Acceptance (Phase 5.3): equal-rank collisions keep the existing entry,
/// so re-merging the same bundle (or two bundles at one tier) is a no-op.
#[test]
fn equal_provenance_tie_keeps_existing_entry() {
    let mut first = FactTable::default();
    first
        .learned_checks
        .push((check("r1", "f", "first"), Provenance::Learned));
    first
        .policy_facts
        .push((policy("p1", "g", "first"), Provenance::Learned));

    let mut second = FactTable::default();
    second
        .learned_checks
        .push((check("r1", "f", "second"), Provenance::Learned));
    second
        .policy_facts
        .push((policy("p1", "g", "second"), Provenance::Learned));

    first.merge(&second);
    assert_eq!(first.learned_checks.len(), 1);
    assert_eq!(first.learned_checks[0].0.message, "first");
    assert_eq!(first.policy_facts.len(), 1);
    assert_eq!(first.policy_facts[0].0.message, "first");
}

// ---------------------------------------------------------------------------
// Receiver qualification: a sink declared under a module is a sink only
// under that module.
// ---------------------------------------------------------------------------

/// Install one language group into a fresh table, the way the scan path
/// does.
fn language_table(entries: Vec<LearnedFactEntry>) -> (TaintConfig, FactTable) {
    let mut config = TaintConfig::default();
    let mut facts = FactTable::default();
    apply_language_entries(&mut config, &mut facts, &entries, &["python"]);
    (config, facts)
}

/// A dotted declaration publishes a bare shadow of its last segment (the
/// walker matches a virtual call by method name and cannot see the module
/// the method was reached through). The shadow must arm only under the
/// declared root - otherwise every object in the program inherits the
/// library's semantics.
#[test]
fn qualified_sink_shadow_requires_the_declared_root() {
    let (_config, facts) = language_table(vec![LearnedFactEntry::LanguageSink {
        language: "python".to_string(),
        call: "pickle.loads".to_string(),
        role: "unsafe_deserialize:unsafe-deserialization".to_string(),
    }]);

    assert!(
        facts.is_receiver_qualified_only("loads"),
        "a name declared only under a root is receiver-gated"
    );
    assert!(
        facts.is_sink_call_scoped("loads", Some("pickle"), None, Some("python")),
        "the declared root still arms"
    );
    assert!(
        !facts.is_sink_call_scoped("loads", Some("json"), None, Some("python")),
        "an unrelated receiver must not inherit the library's semantics"
    );
    // An import origin qualifies too: `from pickle import loads`.
    assert!(facts.is_sink_call_scoped("loads", None, Some("pickle"), Some("python")));
    assert!(!facts.is_sink_call_scoped("loads", None, Some("json"), Some("python")));
}

/// A bare declaration is the receiver-agnostic form (the language
/// builtin's own name), so it keeps matching any receiver.
#[test]
fn bare_sink_declaration_is_not_receiver_gated() {
    let (_config, facts) = language_table(vec![LearnedFactEntry::LanguageSink {
        language: "python".to_string(),
        call: "eval".to_string(),
        role: "code_execution:code-execution".to_string(),
    }]);

    assert!(!facts.is_receiver_qualified_only("eval"));
    assert!(facts.is_sink_call_scoped("eval", Some("engine"), None, Some("python")));
}

/// A bare declaration wins over a qualified one for the same name: the
/// bare form is the receiver-agnostic one.
#[test]
fn bare_declaration_overrides_qualified_declaration_for_the_same_name() {
    let (_config, facts) = language_table(vec![
        LearnedFactEntry::LanguageSink {
            language: "python".to_string(),
            call: "shelve.open".to_string(),
            role: "unsafe_deserialize:unsafe-deserialization".to_string(),
        },
        LearnedFactEntry::LanguageSink {
            language: "python".to_string(),
            call: "open".to_string(),
            role: "path_traversal:path-traversal".to_string(),
        },
    ]);

    assert!(!facts.is_receiver_qualified_only("open"));
    assert!(facts.is_sink_call_scoped("open", Some("anything"), None, Some("python")));
}

/// The qualification survives a table merge: a bundle that declares a
/// dotted sink adds its root to the qualified set.
#[test]
fn receiver_qualification_survives_merge() {
    let (_config, mut facts) = language_table(vec![LearnedFactEntry::LanguageSink {
        language: "python".to_string(),
        call: "pickle.loads".to_string(),
        role: "unsafe_deserialize:unsafe-deserialization".to_string(),
    }]);

    let mut other = FactTable::default();
    other
        .receiver_qualified_sinks
        .entry("loads".to_string())
        .or_default()
        .insert("pickle".to_string());
    facts.merge(&other);

    assert!(facts.is_receiver_qualified_only("loads"));
    assert!(facts.receiver_qualified_sinks["loads"].contains("pickle"));
}

/// A corpus family teaches one call name, but libraries name their siblings by
/// decorating that name (`extractAllTo` / `extractAllToAsync`). A fact must
/// cover the decorated sibling under the same package, and nothing else.
mod mirror_call_tests {
    use super::*;

    fn scoped_table() -> FactTable {
        let mut t = FactTable::default();
        LearnedFactEntry::Sink {
            call: "extractAllTo".into(),
            package: Some("adm-zip".into()),
            dangerous_args: Default::default(),
            binding_args_safe: false,
        }
        .apply(&mut t);
        t
    }

    #[test]
    fn decorated_sibling_arms_under_the_same_package() {
        let t = scoped_table();
        assert!(
            t.is_sink_call_scoped(
                "extractAllToAsync",
                None,
                Some("adm-zip"),
                Some("javascript")
            ),
            "extractAllToAsync must inherit the extractAllTo fact"
        );
    }

    #[test]
    fn decorated_sibling_does_not_arm_under_another_package() {
        let t = scoped_table();
        assert!(
            !t.is_sink_call_scoped(
                "extractAllToAsync",
                None,
                Some("another-zip-lib"),
                Some("javascript")
            ),
            "the mirror must stay package-scoped"
        );
    }

    #[test]
    fn undecorated_unrelated_name_stays_inert() {
        let t = scoped_table();
        assert!(
            !t.is_sink_call_scoped("extractEntryTo", None, Some("adm-zip"), Some("javascript")),
            "only a known decorator suffix qualifies as a mirror"
        );
    }

    #[test]
    fn base_name_is_unchanged_beyond_the_strip() {
        assert_eq!(mirror_call_base("extractAllToAsync"), Some("extractAllTo"));
        assert_eq!(mirror_call_base("readFileSync"), Some("readFile"));
        assert_eq!(mirror_call_base("extractAllTo"), None);
        assert_eq!(mirror_call_base("Async"), None);
    }
}

/// A family declares the package it teaches, but call sites import paths
/// *into* that package: `lodash/template`, `django.db.models.functions`,
/// `@scope/pkg/sub`. Exact-key origin matching made every such fact inert
/// on the family's own positive even though the replay gate accepted it, so
/// a subpath import must resolve to the root package it lives under - and
/// nothing else.
mod subpath_origin_tests {
    use super::*;

    fn table(package: &str, call: &str) -> FactTable {
        let mut t = FactTable::default();
        LearnedFactEntry::Sink {
            call: call.into(),
            package: Some(package.into()),
            dangerous_args: Default::default(),
            binding_args_safe: false,
        }
        .apply(&mut t);
        t
    }

    fn sinks(t: &FactTable, call: &str, origin: &str) -> bool {
        t.is_sink_call_scoped(call, None, Some(origin), Some("python"))
    }

    #[test]
    fn dotted_subpath_import_resolves_to_the_root_package() {
        let t = table("django", "Trunc");
        assert!(
            sinks(&t, "Trunc", "django.db.models.functions"),
            "`from django.db.models.functions import Trunc` is a call into django"
        );
    }

    #[test]
    fn slash_subpath_import_resolves_to_the_root_package() {
        let t = table("lodash", "template");
        assert!(
            sinks(&t, "template", "lodash/template"),
            "`require(\"lodash/template\")` is a call into lodash"
        );
    }

    #[test]
    fn scoped_package_keeps_its_name_segment() {
        let t = table("@acme/zip", "extract");
        assert!(sinks(&t, "extract", "@acme/zip/deep/entry"));
        assert!(
            !sinks(&t, "extract", "@acme/other"),
            "a bare scope must never arm another package"
        );
    }

    #[test]
    fn a_sibling_package_with_the_same_prefix_stays_inert() {
        let t = table("lodash", "template");
        assert!(
            !sinks(&t, "template", "lodash-extra"),
            "separator boundaries only: `lodash-extra` is not lodash"
        );
        assert!(!sinks(&t, "template", "mylodash/template"));
    }

    #[test]
    fn a_deeper_fact_never_widens_to_the_root_package() {
        let t = table("lodash/template", "template");
        assert!(
            !sinks(&t, "template", "lodash"),
            "a fact proven for one subpath says nothing about the whole package"
        );
    }
}

#[cfg(test)]
mod conclusion_override_tests {
    use crate::analysis::taint::facts::{FactTable, LearnedFactEntry};

    fn weak_hash(severity: &str, message: &str, credential: bool) -> LearnedFactEntry {
        LearnedFactEntry::WeakPrimitiveRule {
            rule_id: "weak_hash".into(),
            selector_calls: vec!["createHash".into()],
            bare_calls: vec!["md5".into()],
            selector_slot: 0,
            weak_selectors: vec!["md5".into()],
            requires_credential_context: credential,
            severity: severity.into(),
            message: message.into(),
        }
    }

    fn insecure(severity: &str, message: &str) -> LearnedFactEntry {
        LearnedFactEntry::InsecureConfigRule {
            prefix: "jwt".into(),
            selectors: vec!["none".into()],
            rule_id: "insecure_jwt_algorithm".into(),
            severity: severity.into(),
            message: message.into(),
        }
    }

    fn key_size(min_bits: i64, severity: &str, message: &str) -> LearnedFactEntry {
        LearnedFactEntry::KeySizeRule {
            rule_id: "weak_rsa_key_size".into(),
            call: "generateKeyPair".into(),
            slot: 0,
            min_bits,
            kind: "RSA".into(),
            severity: severity.into(),
            message: message.into(),
        }
    }

    /// A consumer bundle re-authoring a rule must replace the earlier seed's
    /// conclusion, not append a second rule the first-match loop never
    /// reaches. Identity is the rule's call coverage, so an override may
    /// change severity, message, and credential qualification freely.
    #[test]
    fn a_later_weak_hash_fact_overrides_the_same_coverage() {
        let mut t = FactTable::default();
        weak_hash("warning", "", true).apply(&mut t);
        weak_hash("critical", "bundle prose", false).apply(&mut t);

        assert_eq!(t.weak_hash_rules.len(), 1, "{:?}", t.weak_hash_rules);
        let rule = &t.weak_hash_rules[0];
        assert_eq!(rule.severity, "critical");
        assert_eq!(rule.message, "bundle prose");
        assert!(!rule.requires_credential_context);
    }

    /// Different call coverage is a different rule: both must survive, or a
    /// bundle adding `new()` coverage would silently drop the default pack's.
    #[test]
    fn different_call_coverage_is_a_distinct_rule() {
        let mut t = FactTable::default();
        weak_hash("warning", "", true).apply(&mut t);
        let mut other = weak_hash("warning", "", false);
        if let LearnedFactEntry::WeakPrimitiveRule { selector_calls, .. } = &mut other {
            selector_calls.push("new".into());
        }
        other.apply(&mut t);
        assert_eq!(t.weak_hash_rules.len(), 2, "{:?}", t.weak_hash_rules);
    }

    #[test]
    fn insecure_config_and_key_size_override_by_identity() {
        let mut t = FactTable::default();
        insecure("warning", "spec prose").apply(&mut t);
        insecure("critical", "bundle prose").apply(&mut t);
        assert_eq!(t.insecure_config_selectors.len(), 1);
        assert_eq!(t.insecure_config_selectors[0].severity, "critical");
        assert_eq!(t.insecure_config_selectors[0].message, "bundle prose");

        key_size(2048, "warning", "spec prose").apply(&mut t);
        key_size(3072, "critical", "bundle prose").apply(&mut t);
        assert_eq!(t.key_size_rules.len(), 1);
        assert_eq!(t.key_size_rules[0].min_bits, 3072);
        assert_eq!(t.key_size_rules[0].severity, "critical");
        assert_eq!(t.key_size_rules[0].message, "bundle prose");
    }

    /// The key-size floor is monotone: a later seed may tighten it, never
    /// relax it, even while its prose and severity win.
    #[test]
    fn a_later_key_size_fact_cannot_lower_the_floor() {
        let mut t = FactTable::default();
        key_size(4096, "warning", "spec prose").apply(&mut t);
        key_size(1024, "critical", "bundle prose").apply(&mut t);
        assert_eq!(t.key_size_rules.len(), 1);
        assert_eq!(t.key_size_rules[0].min_bits, 4096);
        assert_eq!(t.key_size_rules[0].severity, "critical");
    }

    /// `merge` follows the same identity rules as `apply`, so two assembled
    /// tables combine the way the seeding order promises.
    #[test]
    fn merge_overrides_by_identity() {
        let mut base = FactTable::default();
        weak_hash("warning", "", true).apply(&mut base);
        insecure("warning", "").apply(&mut base);
        key_size(2048, "warning", "").apply(&mut base);

        let mut learned = FactTable::default();
        weak_hash("critical", "bundle prose", false).apply(&mut learned);
        insecure("critical", "bundle prose").apply(&mut learned);
        key_size(4096, "critical", "bundle prose").apply(&mut learned);

        base.merge(&learned);
        assert_eq!(base.weak_hash_rules.len(), 1);
        assert_eq!(base.weak_hash_rules[0].severity, "critical");
        assert_eq!(base.insecure_config_selectors.len(), 1);
        assert_eq!(base.insecure_config_selectors[0].message, "bundle prose");
        assert_eq!(base.key_size_rules.len(), 1);
        assert_eq!(base.key_size_rules[0].min_bits, 4096);
    }
}

#[test]
fn upsert_by_provenance_higher_tier_wins_and_ties_keep_existing() {
    type Fact = (&'static str, u8);
    let key = |a: &Fact, b: &Fact| a.0 == b.0;
    let mut items: Vec<(Fact, Provenance)> = Vec::new();
    upsert_by_provenance(&mut items, ("r", 1), Provenance::Authored, key);
    // Lower tier does not replace.
    upsert_by_provenance(&mut items, ("r", 2), Provenance::Spec, key);
    assert_eq!(items, vec![(("r", 1), Provenance::Authored)]);
    // A tie keeps the existing entry.
    upsert_by_provenance(&mut items, ("r", 3), Provenance::Authored, key);
    assert_eq!(items[0].0, ("r", 1));
    // Higher tier replaces in place.
    upsert_by_provenance(&mut items, ("r", 4), Provenance::Learned, key);
    assert_eq!(items, vec![(("r", 4), Provenance::Learned)]);
    // A different key appends.
    upsert_by_provenance(&mut items, ("s", 5), Provenance::Spec, key);
    assert_eq!(items.len(), 2);
}

/// Package scoping is only real when a resolved origin that is *known to be
/// something else* stops a name's universal twin from arming (#241). With the
/// old fallback, `(package, call)` plus a bare twin changed nothing, so a
/// conversion to package scoping was a no-op by construction. These are the
/// rows of the decision matrix documented on `SinkOrigin`.
mod origin_model_tests {
    use super::*;
    use crate::analysis::taint::facts::sink_scope::SinkOrigin;

    const PKG: &str = "@nestjs/mongoose";

    /// A table with `find` scoped to [`PKG`] and, optionally, the bare twin a
    /// pack row would also declare.
    fn table(bare_twin: bool) -> FactTable {
        let mut t = FactTable::default();
        if bare_twin {
            LearnedFactEntry::Sink {
                call: "find".into(),
                package: None,
                dangerous_args: Default::default(),
                binding_args_safe: false,
            }
            .apply(&mut t);
        }
        LearnedFactEntry::Sink {
            call: "find".into(),
            package: Some(PKG.into()),
            dangerous_args: Default::default(),
            binding_args_safe: false,
        }
        .apply(&mut t);
        t
    }

    fn armed(t: &FactTable, origin: Option<&str>) -> bool {
        t.is_sink_call_scoped("find", None, origin, Some("javascript"))
    }

    #[test]
    fn scoped_fact_arms_under_its_own_origin() {
        assert!(armed(&table(false), Some(PKG)));
        assert!(armed(&table(true), Some(PKG)));
    }

    #[test]
    fn scoped_fact_is_silent_under_a_different_origin() {
        assert!(!armed(&table(false), Some("lodash")));
        assert!(
            !armed(&table(true), Some("lodash")),
            "a bare twin must not resurrect a fact whose origin is another package"
        );
    }

    #[test]
    fn scoped_fact_keeps_its_bare_twin_when_the_origin_is_unknown() {
        assert!(
            armed(&table(true), None),
            "no origin is not evidence of a different package: recall-safe fallback is the decision"
        );
        assert!(!armed(&table(false), None), "no bare twin to fall back to");
    }

    #[test]
    fn an_unscoped_name_still_arms_on_any_origin() {
        let mut t = FactTable::default();
        LearnedFactEntry::Sink {
            call: "system".into(),
            package: None,
            dangerous_args: Default::default(),
            binding_args_safe: false,
        }
        .apply(&mut t);
        for origin in [None, Some("lodash"), Some("fs")] {
            assert!(
                t.is_sink_call_scoped("system", None, origin, Some("javascript")),
                "scoping another name must not silence this one"
            );
        }
    }

    #[test]
    fn boundary_option_reads_as_the_origin_model() {
        assert!(matches!(
            SinkOrigin::from_package(None),
            SinkOrigin::Unknown
        ));
        assert!(matches!(
            SinkOrigin::from_package(Some(PKG)),
            SinkOrigin::Known("@nestjs/mongoose")
        ));
    }
}
