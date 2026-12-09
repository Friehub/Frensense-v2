// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

impl LearnedFactEntry {
    /// Insert this fact into a [`FactTable`] as [`Provenance::Learned`]
    /// (the bundle path: a corpus taught it).
    pub fn apply(&self, table: &mut FactTable) {
        self.apply_with(table, Provenance::Learned);
    }

    /// Insert this fact into a [`FactTable`] under an explicit
    /// [`Provenance`]. The embedded default pack (Phase 5.2) re-ships
    /// spec knowledge through the same entry type, so its provenance must
    /// stay [`Provenance::Spec`] instead of flipping to Learned.
    pub fn apply_with(&self, table: &mut FactTable, provenance: Provenance) {
        match self {
            LearnedFactEntry::Source { pattern, package } => {
                if let Some(pkg) = package {
                    table.scoped_sources.insert((pkg.clone(), pattern.clone()));
                } else {
                    table.learned_sources.insert(pattern.clone());
                }
            }
            LearnedFactEntry::Sink {
                call,
                package,
                dangerous_args,
                binding_args_safe,
            } => {
                // Learned facts refine slots, not semantics: keep a spec-derived role.
                let prior = if let Some(pkg) = package {
                    table
                        .scoped_sink_signatures
                        .get(&(pkg.clone(), call.clone()))
                } else {
                    table.sink_signatures.get(call)
                };
                let role = prior.map(|s| s.role).unwrap_or_default();
                let label = prior.and_then(|s| s.label.clone());
                let idor_keys = prior.map(|s| s.idor_keys.clone()).unwrap_or_default();
                let sig = SinkSignature {
                    call: call.clone(),
                    package: package.clone(),
                    dangerous_args: dangerous_args.clone(),
                    binding_args_safe: *binding_args_safe,
                    global_only: false,
                    idor_keys,
                    role,
                    label,
                    base_kinds: Vec::new(),
                };
                if let Some(pkg) = package {
                    table
                        .scoped_sink_signatures
                        .insert((pkg.clone(), call.clone()), sig);
                } else {
                    table.sink_signatures.insert(call.clone(), sig);
                }
            }
            LearnedFactEntry::Sanitizer {
                call,
                package,
                kind,
                guard_style,
            } => {
                let fact = SanitizerFact {
                    call: call.clone(),
                    package: package.clone(),
                    kind: kind.clone(),
                    sanitizes_args: Default::default(),
                    guard_style: *guard_style,
                };
                if let Some(pkg) = package {
                    table
                        .scoped_sanitizer_facts
                        .insert((pkg.clone(), call.clone()), fact);
                } else {
                    table.sanitizer_facts.insert(call.clone(), fact);
                }
            }
            LearnedFactEntry::Policy {
                rule,
                when_call,
                require,
                scope,
                message,
                severity,
            } => {
                let fact = PolicyFact {
                    rule: rule.clone(),
                    when_call: when_call.clone(),
                    require: require.clone(),
                    scope: *scope,
                    message: message.clone(),
                    severity: severity.clone(),
                    package: None,
                };
                upsert_by_provenance(&mut table.policy_facts, fact, provenance, |a, b| {
                    a.rule == b.rule && a.when_call == b.when_call
                });
            }
            LearnedFactEntry::PolicyScoped {
                rule,
                when_call,
                require,
                scope,
                message,
                severity,
                package,
            } => {
                let fact = PolicyFact {
                    rule: rule.clone(),
                    when_call: when_call.clone(),
                    require: require.clone(),
                    scope: *scope,
                    message: message.clone(),
                    severity: severity.clone(),
                    package: Some(package.clone()),
                };
                upsert_by_provenance(&mut table.policy_facts, fact, provenance, |a, b| {
                    a.rule == b.rule && a.when_call == b.when_call
                });
            }
            LearnedFactEntry::Check {
                rule,
                call,
                message,
                severity,
                unless_guard,
                unless_range_check,
            } => {
                let fact = LearnedCheckFact {
                    rule: rule.clone(),
                    call: call.clone(),
                    message: message.clone(),
                    severity: severity.clone(),
                    unless_guard: unless_guard.clone(),
                    unless_range_check: unless_range_check.clone(),
                };
                upsert_by_provenance(&mut table.learned_checks, fact, provenance, |a, b| {
                    a.rule == b.rule && a.call == b.call
                });
            }
            LearnedFactEntry::MemoryContract {
                name,
                returns_fresh,
                return_capacity,
                consumes_params,
            } => {
                let fact = MemoryContractFact {
                    name: name.clone(),
                    returns_fresh: *returns_fresh,
                    return_capacity: return_capacity.clone(),
                    consumes_params: consumes_params.clone(),
                };
                if let Some(existing) = table
                    .memory_contracts
                    .iter_mut()
                    .find(|c| c.name == fact.name)
                {
                    *existing = fact;
                } else {
                    table.memory_contracts.push(fact);
                }
            }
            LearnedFactEntry::WeakCrypto(fact) => {
                if let Some(existing) = table
                    .weak_crypto_rules
                    .iter_mut()
                    .find(|r| r.rule_id == fact.rule_id && r.call == fact.call)
                {
                    *existing = fact.clone();
                } else {
                    table.weak_crypto_rules.push(fact.clone());
                }
            }
            LearnedFactEntry::GuardBypass(fact) => {
                for c in &fact.containment_callees {
                    table.containment_callees.insert(c.clone(), provenance);
                }
                for s in &fact.credential_sinks {
                    table.credential_sinks.insert(s.clone(), provenance);
                }
                for p in &fact.credential_params {
                    table.credential_params.insert(p.clone(), provenance);
                }
            }
            LearnedFactEntry::SchemaPolicy(fact) => {
                for b in &fact.builders {
                    table.schema_builders.insert(b.clone(), provenance);
                }
                table
                    .schema_enforcers
                    .extend(fact.enforcers.iter().cloned());
                for k in &fact.bound_keywords {
                    table.schema_keywords.insert(k.clone(), provenance);
                }
            }
            LearnedFactEntry::GrammarRole {
                language,
                node_kind,
                role,
            } => {
                table
                    .grammar_roles
                    .insert((language.to_lowercase(), node_kind.clone()), role.clone());
            }
            LearnedFactEntry::GrammarFeature {
                language,
                node_kind,
                feature,
            } => {
                table
                    .grammar_features
                    .entry((language.to_lowercase(), node_kind.clone()))
                    .or_default()
                    .insert(*feature);
            }
            LearnedFactEntry::Allocator { name } => {
                let last = name.rsplit('.').next().unwrap_or(name).to_string();
                table.custom_allocators.insert(name.clone());
                table.custom_allocators.insert(last);
            }
            LearnedFactEntry::Deallocator { name } => {
                let last = name.rsplit('.').next().unwrap_or(name).to_string();
                table.custom_deallocators.insert(name.clone());
                table.custom_deallocators.insert(last);
            }
            LearnedFactEntry::IdorFinderSink { call, keys } => {
                let last = call.rsplit('.').next().unwrap_or(call).to_string();
                table.idor_finder_sinks.insert(call.clone());
                table.idor_finder_sinks.insert(last.clone());
                for k in keys {
                    table.idor_keys.insert(k.clone());
                }
                let sig = SinkSignature {
                    call: call.clone(),
                    package: None,
                    dangerous_args: std::collections::BTreeSet::new(),
                    binding_args_safe: false,
                    global_only: false,
                    // Per-call keys when taught; otherwise the learned global
                    // identity keys (no engine built-in fallback - vocabulary
                    // is spec/bundle-owned, empty disables the gate).
                    idor_keys: if keys.is_empty() {
                        table.idor_keys.iter().cloned().collect()
                    } else {
                        keys.clone()
                    },
                    role: crate::analysis::taint::role::SinkRole::Resource,
                    label: None,
                    base_kinds: Vec::new(),
                };
                table.sink_signatures.insert(call.clone(), sig.clone());
                table.sink_signatures.entry(last).or_insert(sig);
            }
            LearnedFactEntry::IdorKey { key } => {
                table.idor_keys.insert(key.clone());
            }
            LearnedFactEntry::Propagator {
                call,
                input_args,
                preserves_taint,
            } => {
                if *preserves_taint {
                    let last = call.rsplit('.').next().unwrap_or(call).to_string();
                    table.propagators.insert(call.clone(), input_args.clone());
                    table.propagators.insert(last, input_args.clone());
                }
            }
            LearnedFactEntry::GuardDenylistPattern { pattern } => {
                if !table.guard_denylist_patterns.contains(pattern) {
                    table.guard_denylist_patterns.push(pattern.clone());
                }
            }
            LearnedFactEntry::IntegerOverflowRule {
                rule,
                wrap_threshold,
                severity,
                message,
            }
            | LearnedFactEntry::IntegerOverflowUnboundedRule {
                rule,
                wrap_threshold,
                severity,
                message,
            } => {
                let fact = IntegerOverflowRule {
                    rule_id: rule.clone(),
                    wrap_threshold: *wrap_threshold,
                    severity: severity.clone(),
                    message: message.clone(),
                    // The trailing wire variant carries the modality; the
                    // base variant keeps the provable-range contract.
                    unbounded_product: matches!(
                        self,
                        LearnedFactEntry::IntegerOverflowUnboundedRule { .. }
                    ),
                };
                upsert_by_provenance(
                    &mut table.integer_overflow_rules,
                    fact,
                    provenance,
                    |a, b| a.rule_id == b.rule_id && a.wrap_threshold == b.wrap_threshold,
                );
            }
            LearnedFactEntry::Hints { kind, values } => {
                let set = match kind {
                    HintKind::UrlParam => &mut table.url_param_hints,
                    HintKind::UrlArg => &mut table.url_arg_hints,
                    HintKind::UrlLiteral => &mut table.url_literal_hints,
                    HintKind::SecurityContext => &mut table.security_context_hints,
                    HintKind::AuthGuard => &mut table.auth_guard_hints,
                    HintKind::JwtAlgorithm => &mut table.jwt_algorithm_hints,
                    HintKind::CredentialContext => &mut table.credential_context_hints,
                    HintKind::KdfReceiver => &mut table.kdf_receiver_hints,
                    HintKind::PreparedStatementPrefix => &mut table.prepared_statement_prefixes,
                    HintKind::WeakHashDisclaimer => &mut table.weak_hash_disclaimer_tokens,
                    HintKind::BenignMember => &mut table.benign_member_hints,
                };
                set.extend(values.iter().cloned());
            }
            LearnedFactEntry::WeakPrimitiveRule {
                rule_id,
                selector_calls,
                bare_calls,
                selector_slot,
                weak_selectors,
                requires_credential_context,
                severity,
                message,
            } => {
                let fact = WeakPrimitiveRule {
                    rule_id: rule_id.clone(),
                    selector_calls: selector_calls.clone(),
                    bare_calls: bare_calls.clone(),
                    selector_slot: *selector_slot,
                    weak_selectors: weak_selectors.clone(),
                    requires_credential_context: *requires_credential_context,
                    severity: severity.clone(),
                    message: message.clone(),
                };
                // Identity is the rule's call coverage, not the whole struct:
                // a later seed (consumer bundle over default pack) that keeps
                // the same calls but changes severity/message/credential
                // context overrides the earlier rule. Whole-struct dedup made
                // those conclusion fields part of identity, so the "override"
                // appended a second rule that the first-match loop never ran.
                if let Some(existing) = table
                    .weak_hash_rules
                    .iter_mut()
                    .find(|r| r.same_identity(&fact))
                {
                    *existing = fact;
                } else {
                    table.weak_hash_rules.push(fact);
                }
            }
            LearnedFactEntry::InsecureConfigRule {
                prefix,
                selectors,
                rule_id,
                severity,
                message,
            } => {
                let fact = InsecureConfigRule {
                    prefix: prefix.clone(),
                    selectors: selectors.clone(),
                    rule_id: rule_id.clone(),
                    severity: severity.clone(),
                    message: message.clone(),
                };
                if let Some(existing) = table
                    .insecure_config_selectors
                    .iter_mut()
                    .find(|r| r.same_identity(&fact))
                {
                    *existing = fact;
                } else {
                    table.insecure_config_selectors.push(fact);
                }
            }
            LearnedFactEntry::KeySizeRule {
                rule_id,
                call,
                slot,
                min_bits,
                kind,
                severity,
                message,
            } => {
                let fact = KeySizeRule {
                    rule_id: rule_id.clone(),
                    call: call.clone(),
                    slot: *slot,
                    min_bits: *min_bits,
                    kind: kind.clone(),
                    severity: severity.clone(),
                    message: message.clone(),
                };
                if let Some(existing) = table
                    .key_size_rules
                    .iter_mut()
                    .find(|r| r.same_identity(&fact))
                {
                    existing.override_with(&fact);
                } else {
                    table.key_size_rules.push(fact);
                }
            }
            LearnedFactEntry::SuspiciousHashWrappers { calls } => {
                table.suspicious_hash_wrappers.extend(calls.iter().cloned());
            }
            // Phase 6.5: the seven structural vocabularies ship in the
            // default pack (formerly the bare spec seed).
            LearnedFactEntry::StackAllocators { values } => {
                for v in values {
                    if !table.stack_allocators.contains(v) {
                        table.stack_allocators.push(v.clone());
                    }
                }
            }
            LearnedFactEntry::CollectionConstructors { values } => {
                table.collection_constructors.extend(values.iter().cloned());
            }
            LearnedFactEntry::SchemaDescribeMethods { values } => {
                table.schema_describe_methods.extend(values.iter().cloned());
            }
            LearnedFactEntry::NullTokens { values } => {
                table.null_tokens.extend(values.iter().cloned());
            }
            LearnedFactEntry::SessionAccessors { values } => {
                table.session_accessors.extend(values.iter().cloned());
            }
            LearnedFactEntry::ReceiverParams { values } => {
                table.receiver_params.extend(values.iter().cloned());
            }
            LearnedFactEntry::BufferBuiltin {
                name,
                dst_arg,
                src_arg,
                len_arg,
            } => {
                let fact = BufferBuiltinSpec {
                    name: name.clone(),
                    dst_arg: *dst_arg,
                    src_arg: *src_arg,
                    len_arg: *len_arg,
                };
                if !table.buffer_builtins.iter().any(|b| b.name == fact.name) {
                    table.buffer_builtins.push(fact);
                }
            }
            // Language-keyed pack knowledge is installed by
            // `apply_language_entries` (config + facts together, filtered
            // by the scan's languages); the language-agnostic bundle path
            // ignores it so a family bundle can never pollute another
            // language's tables.
            LearnedFactEntry::LanguageSink { .. }
            | LearnedFactEntry::LanguageSinkGlobalOnly { .. }
            | LearnedFactEntry::LanguageSinkSlots { .. }
            | LearnedFactEntry::LanguageSinkScopedRole { .. }
            | LearnedFactEntry::LanguageIdorSink { .. }
            | LearnedFactEntry::LanguageSource { .. }
            | LearnedFactEntry::LanguageSanitizer { .. }
            | LearnedFactEntry::LanguagePropagator { .. }
            | LearnedFactEntry::LanguageSessionRoot { .. }
            | LearnedFactEntry::LanguageRoutePattern { .. }
            | LearnedFactEntry::LanguageHttpClient { .. }
            | LearnedFactEntry::LanguageAmbiguousVerbs { .. } => {}
        }
    }
}
