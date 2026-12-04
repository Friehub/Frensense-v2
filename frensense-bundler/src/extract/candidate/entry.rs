// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Wire entries for `Check` and `Policy` candidates: one family-declared
//! package decides whether the fact is scoped or unscoped.

use frensense_engine::analysis::taint::facts::{LearnedFactEntry, PolicyRequirement, PolicyScope};

pub(crate) fn check_entry(
    rule: &str,
    call: &str,
    message: &str,
    unless_guard: &Option<String>,
    unless_range_check: &Option<Vec<String>>,
    package: &Option<String>,
) -> LearnedFactEntry {
    let Some(pkg) = package else {
        return LearnedFactEntry::Check {
            rule: rule.to_string(),
            call: call.to_string(),
            message: message.to_string(),
            severity: "warning".into(),
            unless_guard: unless_guard.clone(),
            unless_range_check: unless_range_check.clone(),
        };
    };
    LearnedFactEntry::PolicyScoped {
        rule: rule.to_string(),
        when_call: call.to_string(),
        require: check_requirements(unless_guard, unless_range_check),
        scope: PolicyScope::Function,
        message: message.to_string(),
        severity: "warning".into(),
        package: pkg.clone(),
    }
}

/// The enforcement modalities a `Check` declares: absent guard calls and
/// missing literal range checks become the policy's requirements.
pub(crate) fn check_requirements(
    unless_guard: &Option<String>,
    unless_range_check: &Option<Vec<String>>,
) -> Vec<PolicyRequirement> {
    let mut require = Vec::new();
    if let Some(g) = unless_guard {
        require.push(PolicyRequirement::GuardCall { call: g.clone() });
    }
    if let Some(ops) = unless_range_check {
        require.push(PolicyRequirement::RangeCheck { ops: ops.clone() });
    }
    require
}

/// A `Policy` candidate as a wire entry, scoped when the family named a
/// package and unscoped otherwise.
pub(crate) fn policy_entry(
    rule: &str,
    when_call: &str,
    message: &str,
    require: &[PolicyRequirement],
    scope: PolicyScope,
    package: &Option<String>,
) -> LearnedFactEntry {
    match package {
        Some(pkg) => LearnedFactEntry::PolicyScoped {
            rule: rule.to_string(),
            when_call: when_call.to_string(),
            require: require.to_vec(),
            scope,
            message: message.to_string(),
            severity: "warning".into(),
            package: pkg.clone(),
        },
        None => LearnedFactEntry::Policy {
            rule: rule.to_string(),
            when_call: when_call.to_string(),
            require: require.to_vec(),
            scope,
            message: message.to_string(),
            severity: "warning".into(),
        },
    }
}
