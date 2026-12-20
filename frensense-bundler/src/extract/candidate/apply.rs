// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Installing one candidate into a fact table.

use super::*;
use frensense_engine::analysis::taint::facts::{
    FactTable, LearnedCheckFact, MemoryContractFact, PolicyFact, PolicyRequirement, PolicyScope,
    Provenance, SanitizerFact, SinkSignature,
};

/// Apply a candidate to a fact table (for replay).
pub fn apply_candidate(table: &mut FactTable, c: &Candidate) {
    match c {
        Candidate::Sink {
            call,
            package,
            dangerous,
            role,
            label,
            binding_args_safe,
        } => apply_sink(
            table,
            call,
            package,
            dangerous,
            role,
            label,
            *binding_args_safe,
        ),
        Candidate::Source { pattern, package } => apply_source(table, pattern, package),
        Candidate::Propagator {
            call,
            input_args,
            preserves_taint,
        } => apply_propagator(table, call, input_args, *preserves_taint),
        Candidate::Sanitizer {
            call,
            package,
            guard,
            classes,
            family: _,
        } => apply_sanitizer(table, call, package, *guard, classes),
        Candidate::Check {
            rule,
            call,
            message,
            unless_guard,
            unless_range_check,
            package,
        } => apply_check(
            table,
            rule,
            call,
            message,
            unless_guard,
            unless_range_check,
            package,
        ),
        Candidate::Policy {
            rule,
            call,
            message,
            require,
            scope,
            package,
        } => apply_policy(table, rule, call, message, require, *scope, package),
        Candidate::MemoryContract {
            name,
            returns_fresh,
            return_capacity,
            consumes_params,
        } => apply_memory_contract(
            table,
            name,
            *returns_fresh,
            return_capacity,
            consumes_params,
        ),
        Candidate::WeakCrypto { fact } => apply_weak_crypto(table, fact),
        Candidate::GuardBypass { fact } => apply_guard_bypass(table, fact),
        Candidate::IdorFinderSink { call, keys } => apply_idor_finder_sink(table, call, keys),
        Candidate::SchemaPolicy { fact } => apply_schema_policy(table, fact),
        Candidate::IntegerOverflowRule {
            rule,
            wrap_threshold,
            severity,
            message,
            unbounded_product,
        } => apply_overflow_rule(
            table,
            rule,
            *wrap_threshold,
            severity,
            message,
            *unbounded_product,
        ),
    }
}

/// Install a source: the trial table must widen the config exactly as the
/// consumer does, including the (package, pattern) pair of a scoped fact.
fn apply_source(table: &mut FactTable, pattern: &str, package: &Option<String>) {
    table.learned_sources.insert(pattern.to_string());
    if let Some(pkg) = package {
        table
            .scoped_sources
            .insert((pkg.clone(), pattern.to_string()));
    }
}

/// Install a propagator. A declaration with no slots states only that the call
/// is not a barrier - no argument feeds the result - so arming an empty list
/// would make the call a propagator for nothing.
fn apply_propagator(
    table: &mut FactTable,
    call: &str,
    input_args: &[usize],
    preserves_taint: bool,
) {
    if input_args.is_empty() {
        table.propagators.remove(call);
    } else {
        table
            .propagators
            .insert(call.to_string(), input_args.to_vec());
    }
    table
        .propagator_blocks_receiver
        .insert(call.to_string(), !preserves_taint);
}

/// Install a sanitizer, then re-scope it to the classes its families proved.
/// Installing it unscoped here would let the gate approve a fact that cuts
/// another class once loaded.
fn apply_sanitizer(
    table: &mut FactTable,
    call: &str,
    package: &Option<String>,
    guard: bool,
    classes: &[String],
) {
    let fact = SanitizerFact {
        call: call.to_string(),
        package: package.clone(),
        kind: if guard {
            "allowlist".into()
        } else {
            "encode".into()
        },
        sanitizes_args: Default::default(),
        guard_style: guard,
    };
    match package {
        Some(pkg) => {
            table
                .scoped_sanitizer_facts
                .insert((pkg.clone(), call.to_string()), fact);
        }
        None => {
            table.sanitizer_facts.insert(call.to_string(), fact);
        }
    }
    table.scope_sanitizer(call, package.as_deref(), classes);
}

/// Install or replace a weak-crypto rule, keyed by `(rule, call)`.
fn apply_weak_crypto(table: &mut FactTable, fact: &WeakCryptoFact) {
    if let Some(existing) = table
        .weak_crypto_rules
        .iter_mut()
        .find(|c| c.rule_id == fact.rule_id && c.call == fact.call && c.language == fact.language)
    {
        *existing = fact.clone();
    } else {
        table.weak_crypto_rules.push(fact.clone());
    }
}

/// Install the three vocabularies a guard-bypass fact names.
fn apply_guard_bypass(table: &mut FactTable, fact: &GuardBypassFact) {
    for c in &fact.containment_callees {
        table
            .containment_callees
            .insert(c.clone(), Provenance::Learned);
    }
    for s in &fact.credential_sinks {
        table
            .credential_sinks
            .insert(s.clone(), Provenance::Learned);
    }
    for p in &fact.credential_params {
        table
            .credential_params
            .insert(p.clone(), Provenance::Learned);
    }
}

/// Install an IDOR finder sink exactly as the wire entry does: the call name
/// (and its last segment) become finder sinks, the keys join the global
/// identity vocabulary, and a `Resource` signature carrying the per-call keys
/// is registered so taint and the authorization checker see the same fact.
fn apply_idor_finder_sink(table: &mut FactTable, call: &str, keys: &[String]) {
    let last = call.rsplit('.').next().unwrap_or(call).to_string();
    table.idor_finder_sinks.insert(call.to_string());
    table.idor_finder_sinks.insert(last.clone());
    for k in keys {
        table.idor_keys.insert(k.clone());
    }
    let sig = SinkSignature {
        call: call.to_string(),
        package: None,
        dangerous_args: BTreeSet::new(),
        binding_args_safe: false,
        global_only: false,
        idor_keys: if keys.is_empty() {
            table.idor_keys.iter().cloned().collect()
        } else {
            keys.to_vec()
        },
        role: frensense_lang::severity::SinkRole::Resource,
        label: None,
        base_kinds: Vec::new(),
    };
    table.sink_signatures.insert(call.to_string(), sig.clone());
    table.sink_signatures.entry(last).or_insert(sig);
}

/// Install the builders, enforcers and bound keywords a schema policy names.
fn apply_schema_policy(table: &mut FactTable, fact: &SchemaPolicyFact) {
    for b in &fact.builders {
        table.schema_builders.insert(b.clone(), Provenance::Learned);
    }
    for e in &fact.enforcers {
        table.schema_enforcers.insert(e.clone());
    }
    for k in &fact.bound_keywords {
        table.schema_keywords.insert(k.clone(), Provenance::Learned);
    }
}

/// Install or replace an integer-overflow rule, keyed by `(rule, threshold)`.
fn apply_overflow_rule(
    table: &mut FactTable,
    rule: &str,
    wrap_threshold: u128,
    severity: &str,
    message: &str,
    unbounded_product: bool,
) {
    let fact = frensense_engine::analysis::taint::facts::IntegerOverflowRule {
        rule_id: rule.to_string(),
        wrap_threshold,
        severity: severity.to_string(),
        message: message.to_string(),
        unbounded_product,
    };
    let existing = table
        .integer_overflow_rules
        .iter_mut()
        .find(|(r, _)| r.rule_id == fact.rule_id && r.wrap_threshold == fact.wrap_threshold);
    if let Some(slot) = existing {
        *slot = (fact, Provenance::Learned);
    } else {
        table
            .integer_overflow_rules
            .push((fact, Provenance::Learned));
    }
}

/// Install a sink exactly as the wire entry publishes it: package-scoped under
/// `(package, call)`, universal under the bare call name otherwise.
///
/// A universal alias for a scoped fact would replay with semantics no consumer
/// loads: the gate would approve a sink that arms on any receiver, while the
/// shipped bundle arms only under a resolved origin.
fn apply_sink(
    table: &mut FactTable,
    call: &str,
    package: &Option<String>,
    dangerous: &BTreeSet<usize>,
    role: &str,
    label: &Option<String>,
    binding_args_safe: bool,
) {
    let mut sig = if dangerous.is_empty() {
        SinkSignature::all_args(call)
    } else {
        SinkSignature::with_args(call, &dangerous.iter().copied().collect::<Vec<_>>())
    };
    sig.package = package.clone();
    sig.binding_args_safe = binding_args_safe;
    sig.role = frensense_lang::severity::SinkRole::from_tag(role).unwrap_or_default();
    sig.label = label.clone();
    match package {
        Some(pkg) => {
            table
                .scoped_sink_signatures
                .insert((pkg.clone(), call.to_string()), sig);
        }
        None => {
            table.sink_signatures.insert(call.to_string(), sig);
        }
    }
}

/// Install a check: a package-scoped one is replayed as a package-scoped
/// policy so the trial scan exercises the exact publish shape.
fn apply_check(
    table: &mut FactTable,
    rule: &str,
    call: &str,
    message: &str,
    unless_guard: &Option<String>,
    unless_range_check: &Option<Vec<String>>,
    package: &Option<String>,
) {
    let Some(pkg) = package else {
        table.learned_checks.push((
            LearnedCheckFact {
                rule: rule.to_string(),
                call: call.to_string(),
                message: message.to_string(),
                severity: "warning".into(),
                unless_guard: unless_guard.clone(),
                unless_range_check: unless_range_check.clone(),
            },
            Provenance::Learned,
        ));
        return;
    };
    table.policy_facts.push((
        PolicyFact {
            rule: rule.to_string(),
            when_call: call.to_string(),
            require: super::check_requirements(unless_guard, unless_range_check),
            scope: PolicyScope::Function,
            message: message.to_string(),
            severity: "warning".into(),
            package: Some(pkg.clone()),
        },
        Provenance::Learned,
    ));
}

/// Install a policy fact, keeping the package qualification the family declared.
fn apply_policy(
    table: &mut FactTable,
    rule: &str,
    call: &str,
    message: &str,
    require: &[PolicyRequirement],
    scope: PolicyScope,
    package: &Option<String>,
) {
    table.policy_facts.push((
        PolicyFact {
            rule: rule.to_string(),
            when_call: call.to_string(),
            require: require.to_vec(),
            scope,
            message: message.to_string(),
            severity: "warning".into(),
            package: package.clone(),
        },
        Provenance::Learned,
    ));
}

/// Install or replace a memory contract. Replacement is by name: a bundle
/// states one contract per wrapper, and a later family's statement is the one
/// that survives.
fn apply_memory_contract(
    table: &mut FactTable,
    name: &str,
    returns_fresh: bool,
    return_capacity: &CapacitySpec,
    consumes_params: &[usize],
) {
    let fact = MemoryContractFact {
        name: name.to_string(),
        returns_fresh,
        return_capacity: return_capacity.clone(),
        consumes_params: consumes_params.to_vec(),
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
