// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use frensense_engine::analysis::taint::facts::{
    FactTable, PolicyRequirement, PolicyScope, WeakCryptoFact,
};
use frensense_engine::ir::function::FunctionIR;
use rustc_hash::FxHashMap;

use super::super::call_analysis::{
    collect_calls, cross_function_helper, extract_call_arg_literals,
    variant_has_range_check_on_call, CallShape,
};
use super::super::noise::{guard_priority, is_exception_name, looks_taint_relevant};
use super::helpers::package_for_call;
use super::{Candidate, Family};

pub(super) fn trigger_candidates(
    family: &Family,
    builtin: &FactTable,
    pos_calls: &FxHashMap<String, CallShape>,
    neg_calls: &FxHashMap<String, CallShape>,
    policy_authored: bool,
    meta_explicit: bool,
) -> Vec<Candidate> {
    let mut candidates = Vec::new();
    for call in pos_calls.keys() {
        if builtin
            .learned_checks
            .iter()
            .any(|(check, _)| check.call == *call)
        {
            continue;
        }
        if let Some(declared) = &family.declared_check_call {
            if call != declared {
                continue;
            }
        } else if !looks_taint_relevant(call) {
            continue;
        }

        let rule = format!("policy_{call}");
        let message = family
            .metadata
            .observation
            .clone()
            .unwrap_or_else(|| format!("Policy violation: `{call}`"));
        let mut unless_guard = None;
        let mut unless_range_check = None;
        if neg_calls.contains_key(call) {
            let mut eligible_guards: Vec<&String> = neg_calls
                .keys()
                .filter(|guard| {
                    !pos_calls.contains_key(*guard)
                        && builtin.sanitizer_fact(guard).is_none()
                        && !is_exception_name(guard)
                        && looks_taint_relevant(guard)
                })
                .collect();
            eligible_guards.sort_by_key(|guard| {
                (
                    if all_negative_variants_call(family, builtin, guard) {
                        1
                    } else {
                        0
                    },
                    guard_priority(guard),
                    std::cmp::Reverse(*guard),
                )
            });
            unless_guard = eligible_guards.last().cloned().cloned();
            if family.negatives.iter().any(|variant| {
                variant_has_range_check_on_call(std::slice::from_ref(variant), call, Some(builtin))
            }) {
                unless_range_check = Some(vec!["<".into(), ">".into(), "<=".into(), ">=".into()]);
            }
            if unless_guard.is_none() && unless_range_check.is_none() {
                continue;
            }
        }
        if family.declared_check_call.as_ref() == Some(call) && unless_guard.is_some() {
            continue;
        }
        if !meta_explicit && policy_authored {
            candidates.push(Candidate::Check {
                rule,
                call: call.clone(),
                message,
                unless_guard,
                unless_range_check,
                package: package_for_call(family, call, false),
            });
        }
    }

    let Some(trigger) = family
        .declared_check_call
        .as_ref()
        .filter(|_| policy_authored)
    else {
        return candidates;
    };
    if !pos_calls.contains_key(trigger)
        || !neg_calls.contains_key(trigger)
        || builtin
            .learned_checks
            .iter()
            .any(|(check, _)| check.call == *trigger)
    {
        return candidates;
    }

    let explicit_req = !family.metadata.require_arg_keys.is_empty();
    let guard_declared = !family.metadata.guards.is_empty();
    if explicit_req || guard_declared {
        let mut require = Vec::new();
        if guard_declared {
            require.push(PolicyRequirement::RequireCall {
                any_of: family.metadata.guards.clone(),
            });
        }
        for (slot, key) in &family.metadata.require_arg_keys {
            require.push(PolicyRequirement::RequireArgKey {
                slot: *slot,
                keys: vec![key.clone()],
            });
        }
        candidates.push(Candidate::Policy {
            rule: format!("policy_{trigger}"),
            call: trigger.clone(),
            message: policy_message(family, trigger),
            require,
            scope: PolicyScope::Function,
            package: package_for_call(family, trigger, false),
        });
    }

    let mut eligible_guards: Vec<&String> = neg_calls
        .keys()
        .filter(|guard| {
            guard.as_str() != trigger
                && !pos_calls.contains_key(*guard)
                && builtin.sanitizer_fact(guard).is_none()
                && builtin.sink_signature(guard).is_none()
                && !is_exception_name(guard)
                && looks_taint_relevant(guard)
        })
        .collect();
    eligible_guards.sort_by_key(|guard| {
        (
            if all_negative_variants_call(family, builtin, guard) {
                1
            } else {
                0
            },
            guard_priority(guard),
            std::cmp::Reverse(*guard),
        )
    });
    if explicit_req || guard_declared {
        eligible_guards.clear();
    }
    if let Some(guard) = eligible_guards.last() {
        candidates.push(Candidate::Policy {
            rule: format!("policy_{trigger}"),
            call: trigger.clone(),
            message: family.metadata.observation.clone().unwrap_or_else(|| {
                format!("Policy violation: `{trigger}` requires `{guard}` guard")
            }),
            require: vec![PolicyRequirement::GuardCall {
                call: (*guard).clone(),
            }],
            scope: PolicyScope::Function,
            package: package_for_call(family, trigger, false),
        });
    }

    let mut banned: Vec<String> = pos_calls
        .keys()
        .filter(|call| {
            call.as_str() != trigger
                && !neg_calls.contains_key(*call)
                && builtin.sanitizer_fact(call).is_none()
                && builtin.sink_signature(call).is_none()
                && looks_taint_relevant(call)
        })
        .cloned()
        .collect();
    banned.sort();
    if explicit_req || guard_declared {
        banned.clear();
    }
    if let Some(banned_call) = banned.first() {
        candidates.push(Candidate::Policy {
            rule: format!("policy_{trigger}_no_{banned_call}"),
            call: trigger.clone(),
            message: family.metadata.observation.clone().unwrap_or_else(|| {
                format!("Policy violation: `{trigger}` must not co-occur with `{banned_call}`")
            }),
            require: vec![PolicyRequirement::NotCall {
                call: banned_call.clone(),
            }],
            scope: PolicyScope::Function,
            package: package_for_call(family, trigger, false),
        });
    }

    if !explicit_req && !guard_declared {
        if let Some(helper) = cross_function_helper(family, pos_calls, neg_calls, Some(builtin)) {
            if builtin.sanitizer_fact(&helper).is_none() {
                candidates.push(Candidate::Policy {
                    rule: format!("policy_{trigger}_with_{helper}"),
                    call: trigger.clone(),
                    message: family.metadata.observation.clone().unwrap_or_else(|| {
                        format!("Policy violation: `{trigger}` requires `{helper}` enforcement")
                    }),
                    require: vec![PolicyRequirement::RequireCall {
                        any_of: vec![helper],
                    }],
                    scope: PolicyScope::Module,
                    package: package_for_call(family, trigger, false),
                });
            }
        }
    }
    candidates
}

pub(super) fn argument_candidates(
    family: &Family,
    positive_irs: &[FunctionIR],
    negative_irs: &[FunctionIR],
    policy_authored: bool,
) -> Vec<Candidate> {
    let positive_literals = if policy_authored {
        extract_call_arg_literals(positive_irs)
    } else {
        Default::default()
    };
    let negative_literals = extract_call_arg_literals(negative_irs);
    // A literal diff is a policy signal, not an algorithm signal. Only a
    // family that declares a `crypto.*` class may teach weak cryptography
    // from a selector literal; `app.run(host="0.0.0.0")` is a bind address,
    // not a weak hash.
    let crypto_family = family
        .metadata
        .class
        .as_deref()
        .is_some_and(|class| class.starts_with("crypto."));
    let mut candidates = Vec::new();
    for ((call, slot), positive_values) in &positive_literals {
        for positive_value in positive_values {
            let negative_has_value = negative_literals
                .get(&(call.clone(), *slot))
                .is_some_and(|values| values.contains(positive_value));
            if negative_has_value {
                continue;
            }
            candidates.push(Candidate::Policy {
                rule: format!("policy_{call}_banned_arg_{slot}_{positive_value}"),
                call: call.clone(),
                message: family.metadata.observation.clone().unwrap_or_else(|| {
                    format!(
                        "Policy violation: argument {slot} of `{call}` must not be '{positive_value}'"
                    )
                }),
                require: vec![PolicyRequirement::BannedArgLiteral {
                    slot: *slot,
                    values: vec![positive_value.clone()],
                }],
                scope: PolicyScope::Function,
                package: package_for_call(family, call, false),
            });
            if let Some(negative_values) = negative_literals.get(&(call.clone(), *slot)) {
                for negative_value in negative_values {
                    if negative_value == positive_value {
                        continue;
                    }
                    candidates.push(Candidate::Policy {
                        rule: format!("policy_{call}_required_arg_{slot}_{negative_value}"),
                        call: call.clone(),
                        message: family.metadata.observation.clone().unwrap_or_else(|| {
                            format!(
                                "Policy violation: argument {slot} of `{call}` requires '{negative_value}'"
                            )
                        }),
                        require: vec![PolicyRequirement::RequiredArgLiteral {
                            slot: *slot,
                            values: vec![negative_value.clone()],
                        }],
                        scope: PolicyScope::Function,
                        package: package_for_call(family, call, false),
                    });
                }
            }
            if crypto_family {
                candidates.push(Candidate::WeakCrypto {
                    fact: WeakCryptoFact {
                        rule_id: format!("learned_weak_crypto_{call}_{positive_value}"),
                        call: call.clone(),
                        selector_slot: Some(*slot),
                        weak_selectors: vec![positive_value.clone()],
                        severity: family
                            .metadata
                            .severity
                            .as_deref()
                            .unwrap_or("warning")
                            .to_ascii_lowercase(),
                        message: family
                            .metadata
                            .observation
                            .clone()
                            .unwrap_or_else(|| format!("Weak cryptography call `{call}`")),
                        language: family.language().map(str::to_string),
                    },
                });
            }
        }
    }
    candidates
}

fn all_negative_variants_call(family: &Family, builtin: &FactTable, call: &str) -> bool {
    family.negatives.iter().all(|variant| {
        collect_calls(std::slice::from_ref(variant), Some(builtin)).contains_key(call)
    })
}

fn policy_message(family: &Family, trigger: &str) -> String {
    family
        .metadata
        .observation
        .clone()
        .unwrap_or_else(|| format!("Policy violation: `{trigger}`"))
}
