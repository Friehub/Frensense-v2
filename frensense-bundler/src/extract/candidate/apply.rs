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
        } => {
            let mut sig = if dangerous.is_empty() {
                SinkSignature::all_args(call)
            } else {
                SinkSignature::with_args(call, &dangerous.iter().copied().collect::<Vec<_>>())
            };
            sig.package = package.clone();
            sig.binding_args_safe = *binding_args_safe;
            sig.role = frensense_lang::severity::SinkRole::from_tag(role).unwrap_or_default();
            sig.label = label.clone();
            match package {
                Some(pkg) => {
                    // Package-scoped sink: install ONLY under (package, call),
                    // exactly as `LearnedFactEntry::apply_with` publishes it.
                    // A universal alias here would replay the fact with
                    // semantics no consumer loads: the gate would approve a
                    // sink that arms on any receiver, while the shipped
                    // bundle arms only under a resolved origin. Same rule the
                    // sanitizer arm below spells out.
                    table
                        .scoped_sink_signatures
                        .insert((pkg.clone(), call.clone()), sig);
                }
                None => {
                    table.sink_signatures.insert(call.clone(), sig);
                }
            }
        }
        Candidate::Source { pattern, package } => {
            // The trial table must widen the config exactly as the consumer
            // does: `scan_prepared` merges `learned_sources`, and a
            // package-scoped fact also records its (package, pattern) pair so
            // the shipped table matches what was replayed.
            table.learned_sources.insert(pattern.clone());
            if let Some(pkg) = package {
                table.scoped_sources.insert((pkg.clone(), pattern.clone()));
            }
        }
        Candidate::Propagator {
            call,
            input_args,
            preserves_taint,
        } => {
            if input_args.is_empty() {
                // A declaration with no slots states only that the call is
                // not a barrier: no argument feeds the result, so the taint
                // still has to arrive some other way. Arming an empty list
                // would make the call a propagator for nothing.
                table.propagators.remove(call);
            } else {
                table.propagators.insert(call.clone(), input_args.clone());
            }
            table
                .propagator_blocks_receiver
                .insert(call.clone(), !*preserves_taint);
        }
        Candidate::Sanitizer {
            call,
            package,
            guard,
            classes,
            family: _,
        } => {
            let fact = SanitizerFact {
                call: call.clone(),
                package: package.clone(),
                kind: if *guard {
                    "allowlist".into()
                } else {
                    "encode".into()
                },
                sanitizes_args: Default::default(),
                guard_style: *guard,
            };
            // The trial table replays exactly the shape a consumer installs:
            // the fact in its package slot, then re-scoped to the classes the
            // families proved (`FactTable::scope_sanitizer`). Installing it
            // unscoped here would let the gate approve a fact that cuts
            // another class once loaded.
            match package {
                Some(pkg) => {
                    table
                        .scoped_sanitizer_facts
                        .insert((pkg.clone(), call.clone()), fact);
                }
                None => {
                    table.sanitizer_facts.insert(call.clone(), fact);
                }
            }
            table.scope_sanitizer(call, package.as_deref(), classes);
        }
        Candidate::Check {
            rule,
            call,
            message,
            unless_guard,
            unless_range_check,
            package,
        } => {
            // Scoped checks are replayed as package-scoped policies so the
            // trial scan exercises the exact publish shape.
            if let Some(pkg) = package {
                let mut require = Vec::new();
                if let Some(g) = unless_guard {
                    require.push(PolicyRequirement::GuardCall { call: g.clone() });
                }
                if let Some(ops) = unless_range_check {
                    require.push(PolicyRequirement::RangeCheck { ops: ops.clone() });
                }
                table.policy_facts.push((
                    PolicyFact {
                        rule: rule.clone(),
                        when_call: call.clone(),
                        require,
                        scope: PolicyScope::Function,
                        message: message.clone(),
                        severity: "warning".into(),
                        package: Some(pkg.clone()),
                    },
                    Provenance::Learned,
                ));
            } else {
                table.learned_checks.push((
                    LearnedCheckFact {
                        rule: rule.clone(),
                        call: call.clone(),
                        message: message.clone(),
                        severity: "warning".into(),
                        unless_guard: unless_guard.clone(),
                        unless_range_check: unless_range_check.clone(),
                    },
                    Provenance::Learned,
                ));
            }
        }
        Candidate::Policy {
            rule,
            call,
            message,
            require,
            scope,
            package,
        } => {
            table.policy_facts.push((
                PolicyFact {
                    rule: rule.clone(),
                    when_call: call.clone(),
                    require: require.clone(),
                    scope: *scope,
                    message: message.clone(),
                    severity: "warning".into(),
                    package: package.clone(),
                },
                Provenance::Learned,
            ));
        }
        Candidate::MemoryContract {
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
        Candidate::WeakCrypto { fact } => {
            if let Some(existing) = table
                .weak_crypto_rules
                .iter_mut()
                .find(|c| c.rule_id == fact.rule_id && c.call == fact.call)
            {
                *existing = fact.clone();
            } else {
                table.weak_crypto_rules.push(fact.clone());
            }
        }
        Candidate::GuardBypass { fact } => {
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
        Candidate::SchemaPolicy { fact } => {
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
        Candidate::IntegerOverflowRule {
            rule,
            wrap_threshold,
            severity,
            message,
            unbounded_product,
        } => {
            let fact = frensense_engine::analysis::taint::facts::IntegerOverflowRule {
                rule_id: rule.clone(),
                wrap_threshold: *wrap_threshold,
                severity: severity.clone(),
                message: message.clone(),
                unbounded_product: *unbounded_product,
            };
            if let Some(existing) = table
                .integer_overflow_rules
                .iter_mut()
                .find(|(r, _)| r.rule_id == fact.rule_id && r.wrap_threshold == fact.wrap_threshold)
            {
                *existing = (fact, Provenance::Learned);
            } else {
                table
                    .integer_overflow_rules
                    .push((fact, Provenance::Learned));
            }
        }
    }
}
