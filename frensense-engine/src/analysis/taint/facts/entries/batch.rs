// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use rustc_hash::FxHashMap;

use super::super::{
    FactTable, LearnedCheckFact, LearnedFactEntry, PolicyFact, Provenance,
    upsert_by_provenance_indexed,
};

pub(super) fn fact_table_from_entries_with(
    entries: &[LearnedFactEntry],
    provenance: Provenance,
) -> FactTable {
    let mut table = FactTable::default();
    let mut policy_indices = FxHashMap::default();
    let mut check_indices = FxHashMap::default();

    for entry in entries {
        match entry {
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
                upsert_by_provenance_indexed(
                    &mut table.policy_facts,
                    &mut policy_indices,
                    (rule.clone(), when_call.clone()),
                    fact,
                    provenance,
                );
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
                upsert_by_provenance_indexed(
                    &mut table.policy_facts,
                    &mut policy_indices,
                    (rule.clone(), when_call.clone()),
                    fact,
                    provenance,
                );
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
                upsert_by_provenance_indexed(
                    &mut table.learned_checks,
                    &mut check_indices,
                    (rule.clone(), call.clone()),
                    fact,
                    provenance,
                );
            }
            _ => entry.apply_with(&mut table, provenance),
        }
    }

    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::taint::facts::PolicyScope;

    #[test]
    fn large_candidate_set_keeps_first_tied_policy_and_check() {
        const COUNT: usize = 1024;
        let mut entries = Vec::with_capacity(COUNT * 2 + 2);
        for index in 0..COUNT {
            entries.push(LearnedFactEntry::Policy {
                rule: format!("rule_{index}"),
                when_call: format!("trigger_{index}"),
                require: Vec::new(),
                scope: PolicyScope::Function,
                message: format!("policy_{index}"),
                severity: "warning".to_string(),
            });
            entries.push(LearnedFactEntry::Check {
                rule: format!("check_{index}"),
                call: format!("call_{index}"),
                message: format!("check_message_{index}"),
                severity: "warning".to_string(),
                unless_guard: None,
                unless_range_check: None,
            });
        }
        entries.push(LearnedFactEntry::Policy {
            rule: "rule_0".to_string(),
            when_call: "trigger_0".to_string(),
            require: Vec::new(),
            scope: PolicyScope::Function,
            message: "duplicate".to_string(),
            severity: "critical".to_string(),
        });
        entries.push(LearnedFactEntry::Check {
            rule: "check_0".to_string(),
            call: "call_0".to_string(),
            message: "duplicate".to_string(),
            severity: "critical".to_string(),
            unless_guard: None,
            unless_range_check: None,
        });

        let table = fact_table_from_entries_with(&entries, Provenance::Learned);
        assert_eq!(table.policy_facts.len(), COUNT);
        assert_eq!(table.learned_checks.len(), COUNT);
        assert_eq!(table.policy_facts[0].0.message, "policy_0");
        assert_eq!(table.learned_checks[0].0.message, "check_message_0");
    }
}
