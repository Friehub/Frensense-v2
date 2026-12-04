// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use std::collections::{HashMap, HashSet};

use super::super::frc::BundleTrust;
use frensense_engine::analysis::taint::facts::LearnedFactEntry;

use super::payload::EffectiveSanitizerScope;
use super::LoadedBundle;

type SanitizerKey<'a> = (&'a str, Option<&'a str>);

pub(super) fn sanitizer_key(entry: &LearnedFactEntry) -> Option<SanitizerKey<'_>> {
    match entry {
        LearnedFactEntry::Sanitizer { call, package, .. }
        | LearnedFactEntry::LanguageSanitizer { call, package, .. } => {
            Some((call.as_str(), package.as_deref()))
        }
        _ => None,
    }
}

pub(super) fn sanitizer_scope_index(bundle: &LoadedBundle) -> HashMap<SanitizerKey<'_>, &[String]> {
    let mut index = HashMap::with_capacity(bundle.sanitizer_scopes.len());
    for scope in &bundle.sanitizer_scopes {
        index
            .entry((scope.call.as_str(), scope.package.as_deref()))
            .or_insert(scope.classes.as_slice());
    }
    index
}

pub(super) fn policy_status_index(bundle: &LoadedBundle) -> HashMap<&str, &str> {
    let mut index = HashMap::with_capacity(bundle.policy_meta.len());
    for metadata in &bundle.policy_meta {
        index
            .entry(metadata.rule.as_str())
            .or_insert(metadata.status.as_str());
    }
    index
}

pub(super) fn sanitizer_fact_keys(bundle: &LoadedBundle) -> HashSet<SanitizerKey<'_>> {
    bundle
        .learned_facts
        .iter()
        .filter_map(sanitizer_key)
        .collect()
}

pub(super) fn sanitizer_args_index(bundle: &LoadedBundle) -> HashMap<SanitizerKey<'_>, &[usize]> {
    let mut index = HashMap::with_capacity(bundle.sanitizer_args.len());
    for args in &bundle.sanitizer_args {
        index
            .entry((args.call.as_str(), args.package.as_deref()))
            .or_insert(args.args.as_slice());
    }
    index
}

impl LoadedBundle {
    /// The facts this bundle's trust tier permits it to ship.
    #[must_use]
    pub fn effective_learned_facts(&self) -> Vec<LearnedFactEntry> {
        let scopes = sanitizer_scope_index(self);
        let statuses = policy_status_index(self);
        let mut effective = Vec::with_capacity(self.learned_facts.len());

        for entry in &self.learned_facts {
            match entry {
                LearnedFactEntry::Sanitizer { call, package, .. }
                | LearnedFactEntry::LanguageSanitizer { call, package, .. } => {
                    let key = (call.as_str(), package.as_deref());
                    let classes = scopes.get(&key).copied().unwrap_or(&[]);
                    if self
                        .header
                        .trust
                        .may_ship_sanitizer(classes, package.as_deref())
                    {
                        effective.push(entry.clone());
                    }
                }
                LearnedFactEntry::Policy { rule, .. }
                | LearnedFactEntry::PolicyScoped { rule, .. } => {
                    let status = statuses.get(rule.as_str()).copied().unwrap_or("");
                    if status.eq_ignore_ascii_case("removed") {
                        continue;
                    }
                    let mut kept = entry.clone();
                    if status.eq_ignore_ascii_case("deprecated") {
                        match &mut kept {
                            LearnedFactEntry::Policy {
                                message, severity, ..
                            }
                            | LearnedFactEntry::PolicyScoped {
                                message, severity, ..
                            } => {
                                *message = format!("[deprecated] {message}");
                                *severity = "info".to_string();
                            }
                            _ => {}
                        }
                    }
                    effective.push(kept);
                }
                _ => effective.push(entry.clone()),
            }
        }

        effective
    }

    /// Sanitizer class and argument-slot qualifications that this bundle may
    /// ship, joined once for consumers to install consistently.
    #[must_use]
    pub fn effective_sanitizer_scopes(&self) -> Vec<EffectiveSanitizerScope<'_>> {
        let facts = sanitizer_fact_keys(self);
        let args = sanitizer_args_index(self);
        self.sanitizer_scopes
            .iter()
            .filter(|scope| {
                self.header
                    .trust
                    .may_ship_sanitizer(&scope.classes, scope.package.as_deref())
                    && facts.contains(&(scope.call.as_str(), scope.package.as_deref()))
            })
            .map(|scope| {
                let key = (scope.call.as_str(), scope.package.as_deref());
                EffectiveSanitizerScope {
                    call: &scope.call,
                    package: scope.package.as_deref(),
                    classes: &scope.classes,
                    args: args.get(&key).copied().unwrap_or(&[]),
                    family: scope.family.as_deref(),
                }
            })
            .collect()
    }

    /// Reporting tier this bundle declares for a policy rule, capped by its
    /// trust tier. `None` leaves the decision to the consumer's registry.
    #[must_use]
    pub fn policy_tier(&self, rule: &str) -> Option<&str> {
        if let Some(metadata) = self
            .policy_meta
            .iter()
            .find(|metadata| metadata.rule == rule)
        {
            if metadata.status.eq_ignore_ascii_case("removed") {
                return None;
            }
            if !metadata.tier.is_empty() {
                return Some(if self.header.trust.may_ship_policy_tier(&metadata.tier) {
                    metadata.tier.as_str()
                } else {
                    "hygiene"
                });
            }
        }
        match self.header.trust {
            BundleTrust::Certified => None,
            _ => Some("hygiene"),
        }
    }

    /// How many sanitizer facts this bundle carries that its trust tier does
    /// not let it apply.
    ///
    /// A bundle built before class scopes existed (v7) carries sanitizers
    /// with no scope, and a custom bundle may not ship them at all. They are
    /// withheld, which keeps findings visible, but a user whose false
    /// positives came back needs to be told why.
    #[must_use]
    pub fn withheld_sanitizers(&self) -> usize {
        let scopes = sanitizer_scope_index(self);
        let mut carried = 0usize;
        let mut applied = 0usize;
        for key in self.learned_facts.iter().filter_map(sanitizer_key) {
            carried += 1;
            let classes = scopes.get(&key).copied().unwrap_or(&[]);
            if self.header.trust.may_ship_sanitizer(classes, key.1) {
                applied += 1;
            }
        }
        carried.saturating_sub(applied)
    }

    /// One-line explanation for [`Self::withheld_sanitizers`], or `None` when
    /// nothing is withheld.
    #[must_use]
    pub fn withheld_sanitizers_notice(&self) -> Option<String> {
        let n = self.withheld_sanitizers();
        if n == 0 {
            return None;
        }
        let why = if self.header.version < 8 {
            format!(
                "this v{} bundle predates class scopes, so its sanitizers have no class to be limited to",
                self.header.version
            )
        } else {
            "a bundle of this trust tier may only ship sanitizers scoped to a class and a package"
                .to_string()
        };
        Some(format!(
            "{n} sanitizer fact(s) in this bundle were not applied: {why}. Findings they would have silenced are reported; rebuild the bundle with `frensense bundle` to restore them."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{
        BundleHeader, BundleTrust, PolicyMeta, SanitizerArgScope, SanitizerScope,
        SinkBaseKindScope, SinkRoleScope,
    };
    use frensense_engine::analysis::taint::facts::PolicyScope;

    fn loaded_bundle(
        trust: BundleTrust,
        learned_facts: Vec<LearnedFactEntry>,
        sanitizer_scopes: Vec<SanitizerScope>,
        policy_meta: Vec<PolicyMeta>,
        sanitizer_args: Vec<SanitizerArgScope>,
    ) -> LoadedBundle {
        let mut header = BundleHeader::current(0, [0; 32]);
        header.trust = trust;
        LoadedBundle {
            header,
            patterns: Vec::new(),
            learned_facts,
            policy_pack: Vec::new(),
            sanitizer_scopes,
            policy_meta,
            sanitizer_args,
            sink_base_kinds: Vec::<SinkBaseKindScope>::new(),
            sink_roles: Vec::<SinkRoleScope>::new(),
        }
    }

    #[test]
    fn large_side_tables_resolve_sanitizers_and_policy_lifecycle() {
        const SANITIZERS: usize = 1024;
        const POLICIES: usize = 512;

        let mut facts = Vec::with_capacity(SANITIZERS + POLICIES);
        let mut scopes = Vec::with_capacity(SANITIZERS);
        let mut args = Vec::with_capacity(SANITIZERS);
        for index in 0..SANITIZERS {
            let call = format!("sanitize_{index}");
            let package = format!("pkg_{index}");
            facts.push(LearnedFactEntry::Sanitizer {
                call: call.clone(),
                package: Some(package.clone()),
                kind: "allowlist".to_string(),
                guard_style: true,
            });
            scopes.push(SanitizerScope::new(
                call.clone(),
                Some(package.clone()),
                vec!["inj.sql".to_string()],
                None,
            ));
            args.push(SanitizerArgScope {
                call,
                package: Some(package),
                args: vec![index % 3],
            });
        }

        let mut metadata = Vec::with_capacity(POLICIES);
        for index in 0..POLICIES {
            let rule = format!("rule_{index}");
            let status = match index % 3 {
                0 => "active",
                1 => "deprecated",
                _ => "removed",
            };
            facts.push(LearnedFactEntry::Policy {
                rule: rule.clone(),
                when_call: format!("trigger_{index}"),
                require: Vec::new(),
                scope: PolicyScope::Function,
                message: format!("message_{index}"),
                severity: "warning".to_string(),
            });
            metadata.push(PolicyMeta::new(rule, "stable", status));
        }

        let loaded = loaded_bundle(BundleTrust::Certified, facts, scopes, metadata, args);
        let effective = loaded.effective_learned_facts();
        let removed = (0..POLICIES).filter(|index| index % 3 == 2).count();
        assert_eq!(effective.len(), SANITIZERS + POLICIES - removed);
        let sanitizer_scopes = loaded.effective_sanitizer_scopes();
        assert_eq!(sanitizer_scopes.len(), SANITIZERS);
        assert_eq!(sanitizer_scopes[17].args, [2]);
        assert_eq!(loaded.withheld_sanitizers(), 0);

        assert!(effective.iter().any(|entry| {
            matches!(
                entry,
                LearnedFactEntry::Policy {
                    rule,
                    message,
                    severity,
                    ..
                } if rule == "rule_1" && message == "[deprecated] message_1" && severity == "info"
            )
        }));
        assert!(!effective.iter().any(
            |entry| matches!(entry, LearnedFactEntry::Policy { rule, .. } if rule == "rule_2")
        ));
        assert_eq!(loaded.policy_tier("rule_2"), None);
    }

    #[test]
    fn duplicate_side_table_keys_keep_the_first_row() {
        let loaded = loaded_bundle(
            BundleTrust::Certified,
            vec![
                LearnedFactEntry::Sanitizer {
                    call: "sanitize".to_string(),
                    package: Some("pkg".to_string()),
                    kind: "allowlist".to_string(),
                    guard_style: true,
                },
                LearnedFactEntry::Policy {
                    rule: "rule".to_string(),
                    when_call: "trigger".to_string(),
                    require: Vec::new(),
                    scope: PolicyScope::Function,
                    message: "message".to_string(),
                    severity: "warning".to_string(),
                },
            ],
            vec![
                SanitizerScope::new(
                    "sanitize".to_string(),
                    Some("pkg".to_string()),
                    vec!["first".to_string()],
                    None,
                ),
                SanitizerScope::new(
                    "sanitize".to_string(),
                    Some("pkg".to_string()),
                    vec!["second".to_string()],
                    None,
                ),
            ],
            vec![
                PolicyMeta::new("rule", "hygiene", "active"),
                PolicyMeta::new("rule", "stable", "removed"),
            ],
            vec![
                SanitizerArgScope {
                    call: "sanitize".to_string(),
                    package: Some("pkg".to_string()),
                    args: vec![0],
                },
                SanitizerArgScope {
                    call: "sanitize".to_string(),
                    package: Some("pkg".to_string()),
                    args: vec![1],
                },
            ],
        );

        let scopes = loaded.effective_sanitizer_scopes();
        assert_eq!(scopes.len(), 2);
        assert_eq!(scopes[0].classes, ["first"]);
        assert_eq!(scopes[0].args, [0]);
        assert_eq!(loaded.policy_tier("rule"), Some("hygiene"));
        assert!(loaded
            .effective_learned_facts()
            .iter()
            .any(|entry| matches!(entry, LearnedFactEntry::Policy { rule, .. } if rule == "rule")));
    }
}
