// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

impl LearnedFactEntry {
    /// Finding identities this fact's scanner output is keyed by: checker
    /// rule ids and learned sink call names. The bundle-advisory join
    /// (`BundlePattern::rules`) goes through this, so a family's
    /// `[frensense]` metadata can attach to the findings its facts cause.
    /// Entries whose findings use engine-internal rule ids (memory
    /// contracts, guard vocabularies, grammar) contribute none.
    pub fn finding_identities(&self) -> Vec<String> {
        match self {
            LearnedFactEntry::Sink { call, .. }
            | LearnedFactEntry::LanguageSink { call, .. }
            | LearnedFactEntry::LanguageSinkSlots { call, .. }
            | LearnedFactEntry::LanguageSinkScopedRole { call, .. }
            | LearnedFactEntry::IdorFinderSink { call, .. }
            | LearnedFactEntry::LanguageIdorSink { call, .. } => {
                vec![call.clone()]
            }
            LearnedFactEntry::Policy { rule, .. }
            | LearnedFactEntry::PolicyScoped { rule, .. }
            | LearnedFactEntry::Check { rule, .. }
            | LearnedFactEntry::IntegerOverflowRule { rule, .. } => vec![rule.clone()],
            LearnedFactEntry::WeakPrimitiveRule { rule_id, .. }
            | LearnedFactEntry::InsecureConfigRule { rule_id, .. }
            | LearnedFactEntry::KeySizeRule { rule_id, .. } => vec![rule_id.clone()],
            LearnedFactEntry::WeakCrypto(fact) => vec![fact.rule_id.clone()],
            _ => Vec::new(),
        }
    }
}
