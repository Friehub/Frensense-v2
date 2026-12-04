// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

fn io_ids(t: &FactTable) -> Vec<(String, u128, Provenance)> {
    t.integer_overflow_rules
        .iter()
        .map(|(r, p)| (r.rule_id.clone(), r.wrap_threshold, *p))
        .collect()
}

/// Phase 6.1: the spec seed for these tables was deleted, so the
/// default pack is their sole source. For every extension the bare
/// spec seed must contribute nothing, and merging the pack must
/// reproduce the pack's own tables exactly (family-independent
/// vocabulary).
#[test]
fn default_pack_is_the_sole_source_of_the_vacated_tables() {
    let pack =
        fact_table_from_entries_with(default_pack().learned_facts.as_slice(), Provenance::Spec);
    for ext in ["ts", "tsx", "js", "py", "go", "rs"] {
        let (_, spec) = tables_from_exts([ext]);
        let (_, mut with_pack) = tables_from_exts([ext]);
        with_pack.merge(&pack);

        assert!(
            spec.containment_callees.is_empty(),
            "spec still seeds containment_callees for {ext}"
        );
        assert!(
            spec.credential_sinks.is_empty(),
            "spec still seeds credential_sinks for {ext}"
        );
        assert!(
            spec.credential_params.is_empty(),
            "spec still seeds credential_params for {ext}"
        );
        assert!(
            spec.schema_builders.is_empty(),
            "spec still seeds schema_builders for {ext}"
        );
        assert!(
            spec.schema_keywords.is_empty(),
            "spec still seeds schema_keywords for {ext}"
        );
        assert!(
            spec.schema_enforcers.is_empty(),
            "spec still seeds schema_enforcers for {ext}"
        );
        assert!(
            spec.integer_overflow_rules.is_empty(),
            "spec still seeds IO rules for {ext}"
        );
        assert!(
            spec.url_param_hints.is_empty(),
            "spec still seeds url_param_hints for {ext}"
        );
        assert!(
            spec.url_arg_hints.is_empty(),
            "spec still seeds url_arg_hints for {ext}"
        );
        assert!(
            spec.url_literal_hints.is_empty(),
            "spec still seeds url_literal_hints for {ext}"
        );
        assert!(
            spec.security_context_hints.is_empty(),
            "spec still seeds security_context_hints for {ext}"
        );
        assert!(
            spec.auth_guard_hints.is_empty(),
            "spec still seeds auth_guard_hints for {ext}"
        );
        assert!(
            spec.jwt_algorithm_hints.is_empty(),
            "spec still seeds jwt_algorithm_hints for {ext}"
        );
        assert!(
            spec.credential_context_hints.is_empty(),
            "spec still seeds credential_context_hints for {ext}"
        );
        assert!(
            spec.weak_hash_rules.is_empty(),
            "spec still seeds weak_hash_rules for {ext}"
        );
        assert!(
            spec.insecure_config_selectors.is_empty(),
            "spec still seeds insecure_config_selectors for {ext}"
        );
        assert!(
            spec.key_size_rules.is_empty(),
            "spec still seeds key_size_rules for {ext}"
        );
        assert!(
            spec.suspicious_hash_wrappers.is_empty(),
            "spec still seeds suspicious_hash_wrappers for {ext}"
        );
        assert!(
            spec.memory_functions.is_empty(),
            "spec still seeds memory_functions for {ext}"
        );
        assert!(
            spec.buffer_builtins.is_empty(),
            "spec still seeds buffer_builtins for {ext}"
        );
        // Phase 6.5: the seven structural vocabularies moved from the
        // spec seed into the pack - the bare seed now carries no data
        // at all.
        assert!(
            spec.guard_denylist_patterns.is_empty(),
            "spec still seeds guard_denylist_patterns for {ext}"
        );
        assert!(
            spec.stack_allocators.is_empty(),
            "spec still seeds stack_allocators for {ext}"
        );
        assert!(
            spec.collection_constructors.is_empty(),
            "spec still seeds collection_constructors for {ext}"
        );
        assert!(
            spec.schema_describe_methods.is_empty(),
            "spec still seeds schema_describe_methods for {ext}"
        );
        assert!(
            spec.null_tokens.is_empty(),
            "spec still seeds null_tokens for {ext}"
        );
        assert!(
            spec.session_accessors.is_empty(),
            "spec still seeds session_accessors for {ext}"
        );
        assert!(
            spec.receiver_params.is_empty(),
            "spec still seeds receiver_params for {ext}"
        );

        assert_eq!(
            with_pack.containment_callees, pack.containment_callees,
            "containment_callees drifted for {ext}"
        );
        assert_eq!(
            with_pack.credential_sinks, pack.credential_sinks,
            "credential_sinks drifted for {ext}"
        );
        assert_eq!(
            with_pack.credential_params, pack.credential_params,
            "credential_params drifted for {ext}"
        );
        assert_eq!(
            with_pack.schema_builders, pack.schema_builders,
            "schema_builders drifted for {ext}"
        );
        assert_eq!(
            with_pack.schema_keywords, pack.schema_keywords,
            "schema_keywords drifted for {ext}"
        );
        assert_eq!(
            with_pack.schema_enforcers, pack.schema_enforcers,
            "schema_enforcers drifted for {ext}"
        );
        assert_eq!(
            io_ids(&with_pack),
            io_ids(&pack),
            "IO rules drifted for {ext}"
        );
        assert_eq!(
            with_pack.url_param_hints, pack.url_param_hints,
            "url_param_hints drifted for {ext}"
        );
        assert_eq!(
            with_pack.url_arg_hints, pack.url_arg_hints,
            "url_arg_hints drifted for {ext}"
        );
        assert_eq!(
            with_pack.url_literal_hints, pack.url_literal_hints,
            "url_literal_hints drifted for {ext}"
        );
        assert_eq!(
            with_pack.security_context_hints, pack.security_context_hints,
            "security_context_hints drifted for {ext}"
        );
        assert_eq!(
            with_pack.auth_guard_hints, pack.auth_guard_hints,
            "auth_guard_hints drifted for {ext}"
        );
        assert_eq!(
            with_pack.jwt_algorithm_hints, pack.jwt_algorithm_hints,
            "jwt_algorithm_hints drifted for {ext}"
        );
        assert_eq!(
            with_pack.credential_context_hints, pack.credential_context_hints,
            "credential_context_hints drifted for {ext}"
        );
        assert_eq!(
            with_pack.weak_hash_rules, pack.weak_hash_rules,
            "weak_hash_rules drifted for {ext}"
        );
        assert_eq!(
            with_pack.insecure_config_selectors, pack.insecure_config_selectors,
            "insecure_config_selectors drifted for {ext}"
        );
        assert_eq!(
            with_pack.key_size_rules, pack.key_size_rules,
            "key_size_rules drifted for {ext}"
        );
        assert_eq!(
            with_pack.suspicious_hash_wrappers, pack.suspicious_hash_wrappers,
            "suspicious_hash_wrappers drifted for {ext}"
        );
        assert_eq!(
            with_pack.buffer_builtins, pack.buffer_builtins,
            "buffer_builtins drifted for {ext}"
        );
        assert_eq!(
            with_pack.memory_functions, pack.memory_functions,
            "memory_functions drifted for {ext}"
        );
        assert_eq!(
            with_pack.guard_denylist_patterns, pack.guard_denylist_patterns,
            "guard_denylist_patterns drifted for {ext}"
        );
        assert_eq!(
            with_pack.stack_allocators, pack.stack_allocators,
            "stack_allocators drifted for {ext}"
        );
        assert_eq!(
            with_pack.collection_constructors, pack.collection_constructors,
            "collection_constructors drifted for {ext}"
        );
        assert_eq!(
            with_pack.schema_describe_methods, pack.schema_describe_methods,
            "schema_describe_methods drifted for {ext}"
        );
        assert_eq!(
            with_pack.null_tokens, pack.null_tokens,
            "null_tokens drifted for {ext}"
        );
        assert_eq!(
            with_pack.session_accessors, pack.session_accessors,
            "session_accessors drifted for {ext}"
        );
        assert_eq!(
            with_pack.receiver_params, pack.receiver_params,
            "receiver_params drifted for {ext}"
        );
        assert_eq!(
            MemorySummaryRegistry::from_facts(&with_pack).summaries,
            MemorySummaryRegistry::from_facts(&pack).summaries,
            "memory summaries drifted for {ext}"
        );
    }
}
