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
