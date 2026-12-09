// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `reporting.rs` to keep that module readable.

use super::*;

#[must_use]
pub fn explain_rule(id: &str) -> Option<String> {
    use frensense_lang::rule_card::{RuleCard, card_by_id, checker_key, cwe_url};

    let card: &RuleCard = card_by_id(id)?;
    let mut out = format!("{}  {}\n", card.id, card.title);
    let cwes: Vec<String> = card
        .cwe
        .iter()
        .map(|c| format!("{c}  {}", cwe_url(c)))
        .collect();
    out.push_str(&format!("  CWE:  {}\n", cwes.join(", ")));
    if let Some(key) = checker_key(card.id) {
        out.push_str(&format!(
            "  tier: {}\n",
            frensense_lang::severity::checker_rule_tier(key).as_str()
        ));
    }
    out.push_str(&format!("  why:  {}\n", card.why));
    out.push_str(&format!("  fix:  {}\n", card.fix));
    Some(out)
}
#[must_use]
pub fn rule_index() -> String {
    use frensense_lang::rule_card::all_cards;

    let mut out = String::from("Built-in rules (use `frensense explain <rule-id>`):\n\n");
    for card in all_cards() {
        out.push_str(&format!(
            "  {:<32} {:<18} {}\n",
            card.id,
            card.cwe.join(", "),
            card.title
        ));
    }
    out
}
/// The finding-id form (`policy.redirect-challenge`) of a learned rule's
/// raw name (`policy_redirect_challenge`), mirroring the advisory path in
/// the scan runner so `explain` accepts exactly the id a finding prints.
pub(super) fn policy_id(rule: &str) -> String {
    format!(
        "policy.{}",
        rule.trim_start_matches("policy_").replace('_', "-")
    )
}
/// Does a learned fact's raw `rule` name answer to the typed id? Accepts
/// the printed form (`policy.foo-bar`) and the raw rule, since users copy
/// whichever they saw.
pub(super) fn learned_rule_matches(rule: &str, id: &str) -> bool {
    policy_id(rule) == id || rule == id
}
/// One `PolicyRequirement` in prose, for the `requires:` line of a learned
/// policy's card.
pub(super) fn describe_requirement(
    req: &frensense_engine::analysis::taint::facts::PolicyRequirement,
) -> String {
    use frensense_engine::analysis::taint::facts::PolicyRequirement as R;
    fn quoted(values: &[String]) -> String {
        values
            .iter()
            .map(|v| format!("`{v}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
    match req {
        R::GuardCall { call } => format!("guard call `{call}` is present"),
        R::NotCall { call } => format!("no call to `{call}`"),
        R::RangeCheck { ops } => {
            format!(
                "an argument is compared to a literal bound ({})",
                ops.join(", ")
            )
        }
        R::RequireCall { any_of } => {
            format!("one of {} is called", quoted(any_of))
        }
        R::BannedArgLiteral { slot, values } => {
            format!("argument {slot} is not one of {}", quoted(values))
        }
        R::RequiredArgLiteral { slot, values } => {
            format!("argument {slot} is one of {}", quoted(values))
        }
        R::RequireArgKey { slot, keys } => {
            let subject = if *slot == usize::MAX {
                "an argument".to_string()
            } else {
                format!("argument {slot}")
            };
            format!("{subject} carries key {}", quoted(keys))
        }
        R::RequireNamedArgLiteral { name, values } => {
            format!("named argument `{name}` is one of {}", quoted(values))
        }
        R::BannedNamedArgLiteral { name, values } => {
            format!("named argument `{name}` is not one of {}", quoted(values))
        }
    }
}
#[must_use]
pub fn explain_learned_rule(
    id: &str,
    sources: &[(&str, &frensense_bundler::format::LoadedBundle)],
) -> Option<String> {
    use frensense_engine::analysis::taint::facts::{AuthoredPolicyEntry, LearnedFactEntry as E};

    let mut out = String::new();
    for (label, bundle) in sources {
        // Per-family advisory metadata, joined back to findings by
        // `BundlePattern::rules` (the finding identities the family's
        // facts publish).
        for pat in &bundle.patterns {
            let joined = pat.rules.iter().any(|r| r == id);
            if !joined && pat.id != id {
                continue;
            }
            out.push_str(&format!("{id}  Advisory pattern (from {label})\n"));
            if let Some(cwe) = &pat.cwe {
                out.push_str(&format!("  CWE:  {cwe}\n"));
            }
            if let Some(sev) = &pat.severity {
                out.push_str(&format!("  severity: {sev}\n"));
            }
            if let Some(owasp) = &pat.owasp {
                out.push_str(&format!("  owasp: {owasp}\n"));
            }
            if let Some(text) = &pat.observation {
                out.push_str(&format!("  why:  {text}\n"));
            }
            if let Some(text) = &pat.impact {
                out.push_str(&format!("  impact: {text}\n"));
            }
            if let Some(text) = &pat.improvement {
                out.push_str(&format!("  fix:  {text}\n"));
            }
        }

        for fact in &bundle.learned_facts {
            match fact {
                E::Policy {
                    rule,
                    when_call,
                    require,
                    scope,
                    message,
                    severity,
                    ..
                }
                | E::PolicyScoped {
                    rule,
                    when_call,
                    require,
                    scope,
                    message,
                    severity,
                    ..
                } if learned_rule_matches(rule, id) => {
                    out.push_str(&format!(
                        "{}  Learned policy (from {label})\n",
                        policy_id(rule)
                    ));
                    out.push_str(&format!("  severity: {severity}\n"));
                    out.push_str(&format!("  trigger:  call to `{when_call}`\n"));
                    out.push_str(&format!(
                        "  scope:    {}\n",
                        match scope {
                            frensense_engine::analysis::taint::facts::PolicyScope::Function =>
                                "same function",
                            frensense_engine::analysis::taint::facts::PolicyScope::Module =>
                                "any function in the scanned program",
                        }
                    ));
                    if require.is_empty() {
                        out.push_str(
                            "  requires: nothing else - the trigger alone is the violation\n",
                        );
                    } else {
                        let reqs: Vec<String> = require.iter().map(describe_requirement).collect();
                        out.push_str(&format!("  requires: {}\n", reqs.join("; ")));
                    }
                    out.push_str(&format!("  why:  {message}\n"));
                }
                E::Check {
                    rule,
                    call,
                    message,
                    severity,
                    unless_guard,
                    unless_range_check,
                } if learned_rule_matches(rule, id) => {
                    out.push_str(&format!(
                        "{}  Learned check (from {label})\n",
                        policy_id(rule)
                    ));
                    out.push_str(&format!("  severity: {severity}\n"));
                    out.push_str(&format!("  trigger:  call to `{call}`\n"));
                    if let Some(guard) = unless_guard {
                        out.push_str(&format!("  unless:   guard `{guard}` is present\n"));
                    }
                    if let Some(ops) = unless_range_check {
                        out.push_str(&format!(
                            "  unless:   an argument is compared to a literal bound ({})\n",
                            ops.join(", ")
                        ));
                    }
                    out.push_str(&format!("  why:  {message}\n"));
                }
                _ => {}
            }
        }

        // Hand-authored policy entries a bundle may also carry.
        for entry in &bundle.policy_pack {
            match entry {
                AuthoredPolicyEntry::Policy(pf) if learned_rule_matches(&pf.rule, id) => {
                    out.push_str(&format!(
                        "{}  Authored policy (from {label})\n",
                        policy_id(&pf.rule)
                    ));
                    out.push_str(&format!("  severity: {}\n", pf.severity));
                    out.push_str(&format!("  trigger:  call to `{}`\n", pf.when_call));
                    if pf.require.is_empty() {
                        out.push_str(
                            "  requires: nothing else - the trigger alone is the violation\n",
                        );
                    } else {
                        let reqs: Vec<String> =
                            pf.require.iter().map(describe_requirement).collect();
                        out.push_str(&format!("  requires: {}\n", reqs.join("; ")));
                    }
                    out.push_str(&format!("  why:  {}\n", pf.message));
                }
                AuthoredPolicyEntry::IntegerOverflowRule {
                    rule,
                    wrap_threshold,
                    severity,
                    message,
                } if learned_rule_matches(rule, id) => {
                    out.push_str(&format!(
                        "{}  Authored overflow rule (from {label})\n",
                        policy_id(rule)
                    ));
                    out.push_str(&format!("  severity: {severity}\n"));
                    out.push_str(&format!(
                        "  wraps when an operand exceeds {wrap_threshold} (or is unbounded)\n"
                    ));
                    out.push_str(&format!("  why:  {message}\n"));
                }
                _ => {}
            }
        }
    }
    (!out.is_empty()).then_some(out)
}
#[must_use]
pub fn bundle_rule_index(bundle: &frensense_bundler::format::LoadedBundle) -> String {
    use frensense_engine::analysis::taint::facts::LearnedFactEntry as E;

    let mut rows: Vec<(String, String, String)> = Vec::new();
    for pat in &bundle.patterns {
        let message = pat.observation.clone().unwrap_or_default();
        let kind = pat
            .cwe
            .as_deref()
            .map_or_else(|| "advisory".to_string(), |c| format!("advisory, {c}"));
        if pat.rules.is_empty() {
            rows.push((pat.id.clone(), kind, message));
        } else {
            for rule in &pat.rules {
                rows.push((rule.clone(), kind.clone(), message.clone()));
            }
        }
    }
    for fact in &bundle.learned_facts {
        match fact {
            E::Policy {
                rule,
                message,
                severity,
                ..
            }
            | E::PolicyScoped {
                rule,
                message,
                severity,
                ..
            } => rows.push((
                policy_id(rule),
                format!("policy, {severity}"),
                message.clone(),
            )),
            E::Check {
                rule,
                message,
                severity,
                ..
            } => rows.push((
                policy_id(rule),
                format!("check, {severity}"),
                message.clone(),
            )),
            _ => {}
        }
    }
    if rows.is_empty() {
        return String::new();
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.dedup_by(|a, b| a.0 == b.0);

    let mut out = String::from(
        "\nBundle-learned rules (describe one: `frensense explain <rule-id> -b <bundle>`):\n\n",
    );
    for (id, kind, message) in rows {
        let first = message.lines().next().unwrap_or("");
        out.push_str(&format!("  {id:<40} {kind:<24} {first}\n"));
    }
    out
}
