// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::install_language_group;
use crate::analysis::taint::config::TaintConfig;
use crate::analysis::taint::facts::{FactTable, LearnedFactEntry};
use crate::analysis::taint::role::SinkRole;
use std::collections::BTreeSet;

#[test]
fn scoped_sink_role_index_keeps_first_matching_role() {
    let entries = [
        LearnedFactEntry::LanguageSinkScopedRole {
            language: "python".to_string(),
            call: "execute".to_string(),
            package: "db-driver".to_string(),
            role: "execution".to_string(),
        },
        LearnedFactEntry::LanguageSinkScopedRole {
            language: "python".to_string(),
            call: "execute".to_string(),
            package: "db-driver".to_string(),
            role: "response".to_string(),
        },
        LearnedFactEntry::LanguageSinkSlots {
            language: "python".to_string(),
            call: "execute".to_string(),
            package: Some("db-driver".to_string()),
            dangerous_args: BTreeSet::from([0]),
            binding_args_safe: false,
        },
    ];
    let group: Vec<_> = entries.iter().collect();
    let mut config = TaintConfig::default();
    let mut facts = FactTable::default();

    install_language_group(&mut config, &mut facts, &group);

    assert_eq!(
        facts
            .scoped_sink_signatures
            .get(&("db-driver".to_string(), "execute".to_string()))
            .map(|signature| signature.role),
        Some(SinkRole::Execution)
    );
}

fn weak_crypto_entry(language: &str) -> LearnedFactEntry {
    use crate::analysis::taint::facts::WeakCryptoFact;
    LearnedFactEntry::WeakCrypto(WeakCryptoFact {
        rule_id: "learned_fast_hash_md5".into(),
        call: "fast_hash".into(),
        selector_slot: Some(0),
        weak_selectors: vec!["md5".into()],
        severity: "warning".into(),
        message: String::new(),
        language: Some(language.to_string()),
    })
}

fn weak_crypto_languages(entries: Vec<LearnedFactEntry>) -> Vec<String> {
    entries
        .into_iter()
        .filter_map(|e| match e {
            LearnedFactEntry::WeakCrypto(f) => f.language,
            _ => None,
        })
        .collect()
}

#[test]
fn a_typescript_weak_crypto_rule_arms_the_javascript_group() {
    let langs = weak_crypto_languages(super::distribute_fact_language(&weak_crypto_entry(
        "typescript",
    )));
    assert_eq!(langs, ["javascript", "typescript"]);
}

#[test]
fn a_python_weak_crypto_rule_stays_single_and_unscoped_stays_unscoped() {
    assert_eq!(
        weak_crypto_languages(super::distribute_fact_language(&weak_crypto_entry(
            "python"
        ))),
        ["python"]
    );
    use crate::analysis::taint::facts::WeakCryptoFact;
    let unscoped = LearnedFactEntry::WeakCrypto(WeakCryptoFact {
        rule_id: "legacy".into(),
        call: "fast_hash".into(),
        selector_slot: None,
        weak_selectors: vec![],
        severity: "warning".into(),
        message: String::new(),
        language: None,
    });
    assert!(
        weak_crypto_languages(super::distribute_fact_language(&unscoped)).is_empty(),
        "an unscoped rule must not be given a language"
    );
}
