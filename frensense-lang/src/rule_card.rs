// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Rule cards: the one place a finding's identity, title, CWE and advice
//! live. Terminal, SARIF, JSON and `explain` all render from here, so the
//! surfaces cannot drift and a built-in rule cannot ship without a CWE
//! (see the coverage tests here and in `frensense-packgen`).
//!
//! Taint findings resolve a card from the sink label slug
//! (`SinkLabel::slug`); non-dataflow checkers resolve one from the checker
//! rule id. A shipped co-occurrence policy resolves its card from the same
//! rule id, which is how a policy owns its CWE (`cookie_secure_missing` is
//! CWE-614 wherever it was taught) - every policy the default pack can emit
//! must have a card, enforced by `frensense-packgen`. Bundle-learned and user
//! policy rules outside that registry are not listed: they carry their own
//! prose, and their CWE comes from the bundle pattern overlay.

use crate::severity::SinkRole;

/// Static description of one built-in rule.
#[derive(Debug, PartialEq, Eq)]
pub struct RuleCard {
    /// Stable id, `taint.<class>` or `check.<class>`. Never contains
    /// whitespace, backticks, or finding-specific text.
    pub id: &'static str,
    /// Short class name: "SQL injection".
    pub title: &'static str,
    /// CWE ids, primary first. Never empty for a built-in rule.
    pub cwe: &'static [&'static str],
    /// One sentence: why this is a problem.
    pub why: &'static str,
    /// One sentence: how to fix it.
    pub fix: &'static str,
}

const fn card(
    id: &'static str,
    title: &'static str,
    cwe: &'static [&'static str],
    why: &'static str,
    fix: &'static str,
) -> RuleCard {
    RuleCard {
        id,
        title,
        cwe,
        why,
        fix,
    }
}

/// Fallback card ids: the ones that name no vulnerability class.
///
/// A finding that resolves to one of these says only "untrusted data reached
/// a sensitive operation": the sink's class is unknown, so the report gives
/// the reader nothing to fix, suppress or trend. The scanner's reporting
/// policy drops those findings instead of printing them.
const GENERIC_IDS: &[&str] = &["taint.untrusted-data", "taint.injection"];

impl RuleCard {
    /// Does this card name no vulnerability class (a fallback card)?
    #[must_use]
    pub fn is_generic(&self) -> bool {
        GENERIC_IDS.contains(&self.id)
    }
}

mod check_table;
mod taint_table;

use check_table::CHECK;
use taint_table::TAINT;

/// Resolve the card for a taint finding.
///
/// `label` is the sink label slug (`SinkLabel::slug`), `role` the sink's
/// role, `idor` whether the finding's class is an access-control shape.
/// Always returns a card: unlabeled sinks fall back by role to the
/// generic injection / untrusted-data cards.
#[must_use]
pub fn taint_card(label: Option<&str>, role: SinkRole, idor: bool) -> &'static RuleCard {
    if idor {
        return taint_by_slug("idor");
    }
    let slug = match (label, role) {
        // "eval" is the historic slug for code-execution sinks.
        (Some("eval"), _) => "execution",
        (Some(l), _) if find(TAINT, l).is_some() => l,
        (_, SinkRole::Xss) => "xss",
        (_, SinkRole::Execution) => "injection",
        _ => "other",
    };
    taint_by_slug(slug)
}

fn taint_by_slug(slug: &str) -> &'static RuleCard {
    find(TAINT, slug).unwrap_or_else(|| find(TAINT, "other").expect("fallback card"))
}

/// The taint class a CWE id names, as `(role, label slug)`.
///
/// Corpus families declare `cwe:` in their `[frensense]` block and the bundler
/// records it on the published advisory pattern, so this is class information
/// every `.frc` has always carried. Deriving a learned sink's role and label
/// from it classifies the sink **without a bundle format change**, which is
/// what keeps previously published bundles loadable.
///
/// Only the TAINT cards are considered: a CWE that only a checker rule names
/// (weak hash, TOCTOU) says nothing about what a sink does with its input.
#[must_use]
pub fn taint_class_for_cwe(cwe: &str) -> Option<(SinkRole, &'static str)> {
    let want = cwe.trim();
    // Parent CWEs describe "improper validation" in general, not what a sink
    // does with its input, and several class cards list them. Deriving a
    // class from one would invent a verdict the corpus never made.
    const BROAD: &[&str] = &["cwe-20", "cwe-74", "cwe-693"];
    let lower = want.to_ascii_lowercase();
    if BROAD.contains(&lower.as_str()) {
        return None;
    }
    // CWE variants an advisory files a defect under that our cards name by
    // their canonical id: Django's SQL injection is CWE-564, argument
    // injection is CWE-88. Aliased here rather than appended to the cards so
    // a finding's own CWE tags keep the canonical id.
    const ALIASES: &[(&str, &str)] = &[("cwe-564", "sql"), ("cwe-88", "command")];
    if let Some((_, slug)) = ALIASES.iter().find(|(alias, _)| *alias == lower) {
        return Some((taint_role_for_slug(slug), *slug));
    }
    TAINT
        .iter()
        // A generic card ("untrusted data reaches a sensitive operation")
        // names no class, so landing on one would classify nothing. CWE-20
        // and CWE-74 are attached to those catch-all cards.
        .filter(|(_, c)| !c.is_generic())
        .find(|(_, c)| c.cwe.iter().any(|id| id.eq_ignore_ascii_case(want)))
        .map(|(slug, _)| (taint_role_for_slug(slug), *slug))
}

/// The role a taint card's class implies. Classes with a dedicated role keep
/// it; every other class is code/SQL/command/deserialization, i.e.
/// `Execution`.
/// The role and label slug a corpus class id names (`inj.sql` ->
/// `(Execution, "sql")`).
///
/// A family declares its class id (`class: inj.sql`); the *card* the engine
/// reports under is keyed by the id's last segment. Resolving it here keeps the
/// bundler from inventing a class the registry does not have: an unknown id
/// yields `None`, and the caller leaves the sink unclassified instead of
/// guessing.
#[must_use]
pub fn taint_class_for_class_id(id: &str) -> Option<(SinkRole, &'static str)> {
    let slug = id.rsplit('.').next()?;
    TAINT
        .iter()
        .find(|(known, card)| *known == slug && !card.is_generic())
        .map(|(known, _)| (taint_role_for_slug(known), *known))
}

fn taint_role_for_slug(slug: &str) -> SinkRole {
    match slug {
        "traversal" => SinkRole::Resource,
        "storage" => SinkRole::Storage,
        "xss" => SinkRole::Xss,
        "response" => SinkRole::Response,
        "validation" => SinkRole::Validation,
        _ => SinkRole::Execution,
    }
}

/// Does a taint finding on this `(label, role)` pair name a vulnerability
/// class a consumer can act on?
///
/// Single source of truth for "is this taint finding reportable". The bundler's
/// replay gate and the CLI's advisory policy both answer it here, because they
/// answered it separately before: the gate asked only whether a finding
/// existed, the CLI asked whether it named a class, and the gate came to
/// approve learned sinks no surface would ever report.
#[must_use]
pub fn names_vulnerability_class(label: Option<&str>, role: SinkRole, idor: bool) -> bool {
    !taint_card(label, role, idor).is_generic()
}

/// Card for a built-in checker rule id, if one exists.
#[must_use]
pub fn checker_card(rule: &str) -> Option<&'static RuleCard> {
    find(CHECK, rule)
}

/// The checker rule key (`weak_hash`) a card id (`check.weak-hash`) belongs
/// to, for callers that hold a card id but need the registry key (tier,
/// suppression, per-rule scoring).
#[must_use]
pub fn checker_key(card_id: &str) -> Option<&'static str> {
    CHECK.iter().find(|(_, c)| c.id == card_id).map(|(k, _)| *k)
}

/// Card by its stable id (`taint.sql-injection`, `check.weak-hash`).
#[must_use]
pub fn card_by_id(id: &str) -> Option<&'static RuleCard> {
    all_cards().find(|c| c.id == id)
}

/// Every built-in card: taint first, then checkers.
pub fn all_cards() -> impl Iterator<Item = &'static RuleCard> {
    TAINT.iter().chain(CHECK.iter()).map(|(_, c)| c)
}

/// Sink-label slugs that have a card (for coverage tests in crates that
/// own the label enum).
pub fn taint_slugs() -> impl Iterator<Item = &'static str> {
    TAINT.iter().map(|(s, _)| *s)
}

fn find(table: &'static [(&'static str, RuleCard)], key: &str) -> Option<&'static RuleCard> {
    table.iter().find(|(k, _)| *k == key).map(|(_, c)| c)
}

/// Reference URL for a CWE id such as `CWE-89`.
#[must_use]
pub fn cwe_url(cwe: &str) -> String {
    let n = cwe.trim_start_matches("CWE-");
    format!("https://cwe.mitre.org/data/definitions/{n}.html")
}
#[cfg(test)]
mod cwe_class_tests;
#[cfg(test)]
mod tests;
