// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Phase 2.3: bundle patterns join to findings through
//! `BundlePattern::rules` and overlay the consumer advisory path.

use super::{advisory_from_checker, apply_bundle_pattern};
use crate::Severity;
use crate::engine::Engine;
use frensense_bundler::format::{BundlePattern, BundlePayload, write_bundle};
use frensense_engine::analysis::taint::facts::Provenance;
use frensense_engine::checks::CheckerFinding;

fn checker(rule: &str, message: &str) -> CheckerFinding {
    CheckerFinding {
        function: "handler".to_string(),
        rule: rule.to_string(),
        message: message.to_string(),
        params: vec![],
        span: None,
        severity: String::new(),
        provenance: Provenance::Spec,
    }
}

fn checker_with(rule: &str, message: &str, severity: &str) -> CheckerFinding {
    CheckerFinding {
        severity: severity.to_string(),
        ..checker(rule, message)
    }
}

fn pattern(rules: &[&str]) -> BundlePattern {
    BundlePattern {
        id: "family-a".to_string(),
        observation: Some("family observation".to_string()),
        impact: Some("family impact".to_string()),
        improvement: Some("family fix".to_string()),
        cwe: Some("CWE-79".to_string()),
        cvss: Some(7.5),
        owasp: Some("A03:2021".to_string()),
        severity: Some("Critical".to_string()),
        rules: rules.iter().map(|r| r.to_string()).collect(),
    }
}

fn pattern_map(rules: &[&str]) -> rustc_hash::FxHashMap<String, BundlePattern> {
    let mut map = rustc_hash::FxHashMap::default();
    for r in rules {
        map.insert(r.to_string(), pattern(rules));
    }
    map
}

#[test]
fn fact_severity_outranks_the_rule_registry() {
    let registry = advisory_from_checker(
        &checker("weak_hash", ""),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &rustc_hash::FxHashMap::default(),
    );
    assert_eq!(registry.severity, Severity::Warning, "registry baseline");

    // Promotion: the fact concluded this finding is critical.
    let promoted = advisory_from_checker(
        &checker_with("weak_hash", "", "critical"),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &rustc_hash::FxHashMap::default(),
    );
    assert_eq!(promoted.severity, Severity::Critical);

    // Demotion: the fact says low; `low` is part of the six-label
    // vocabulary now, not an unparsed label that silently keeps warning.
    let demoted = advisory_from_checker(
        &checker_with("weak_hash", "", "low"),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &rustc_hash::FxHashMap::default(),
    );
    assert_eq!(demoted.severity, Severity::Info);
}

#[test]
fn learned_policy_advisory_exposes_category_and_provenance() {
    let mut finding = checker("custom_policy", "requires authorization");
    finding.params.push(("finding_kind", "policy".to_string()));
    finding.provenance = Provenance::Learned;

    let advisory = advisory_from_checker(
        &finding,
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &rustc_hash::FxHashMap::default(),
    );

    assert_eq!(advisory.confidence, 0.75);
    assert!(advisory.tags.iter().any(|tag| tag == "policy"));
    assert!(advisory.tags.iter().any(|tag| tag == "provenance:learned"));
}

/// A bundle pattern is the last word on severity: it overrides both the
/// registry and the fact.
#[test]
fn pattern_severity_overlays_the_fact_severity() {
    let advisories = advisory_from_checker(
        &checker_with("policy_custom_rule", "", "low"),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &pattern_map(&["policy_custom_rule"]),
    );
    assert_eq!(advisories.severity, Severity::Critical);
}

#[test]
fn bundle_pattern_uses_the_shared_six_label_vocabulary() {
    let mut advisory = advisory_from_checker(
        &checker("policy_custom_rule", ""),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &rustc_hash::FxHashMap::default(),
    );
    let mut p = pattern(&[]);
    p.severity = Some("high".to_string());
    apply_bundle_pattern(&mut advisory, &p);
    assert_eq!(advisory.severity, Severity::Warning);
    p.severity = Some("low".to_string());
    apply_bundle_pattern(&mut advisory, &p);
    assert_eq!(advisory.severity, Severity::Info);
}

#[test]
fn pattern_overlays_registry_when_rules_match() {
    let advisories = super::advisory_from_checker(
        &checker("policy_custom_rule", ""),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &pattern_map(&["policy_custom_rule"]),
    );
    assert_eq!(advisories.severity, Severity::Critical);
    assert_eq!(advisories.observation, "family observation");
    assert_eq!(advisories.impact, "family impact");
    assert_eq!(advisories.improvement, "family fix");
    assert_eq!(
        advisories.tags,
        [
            "checker",
            "policy_custom_rule",
            "policy",
            "policy_finding",
            "provenance:spec",
            "CWE-79",
            "CVSS:7.5",
            "A03:2021"
        ]
    );
}

#[test]
fn fact_prose_wins_over_pattern_observation() {
    let advisories = advisory_from_checker(
        &checker("policy_custom_rule", "fact-authored prose"),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &pattern_map(&["policy_custom_rule"]),
    );
    assert_eq!(advisories.observation, "fact-authored prose");
    assert_eq!(
        advisories.severity,
        Severity::Critical,
        "severity overlay is independent of prose precedence"
    );
}

#[test]
fn unknown_pattern_severity_keeps_registry_tier() {
    let mut p = pattern(&["policy_custom_rule"]);
    p.severity = Some("Bogus".to_string());
    let mut advisories = advisory_from_checker(
        &checker("policy_custom_rule", ""),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &rustc_hash::FxHashMap::default(),
    );
    let registry_tier = advisories.severity;
    apply_bundle_pattern(&mut advisories, &p);
    assert_eq!(advisories.severity, registry_tier);
}

#[test]
fn unmatched_rule_keeps_registry_behavior() {
    let advisories = advisory_from_checker(
        &checker("policy_custom_rule", ""),
        "src/app.ts",
        3,
        1,
        Engine::next_file_id(0),
        &pattern_map(&["some_other_rule"]),
    );
    assert_eq!(advisories.severity, Severity::Warning);
    assert!(
        !advisories.tags.iter().any(|t| t.starts_with("CWE-")),
        "no pattern overlay without a rules match: {:?}",
        advisories.tags
    );
}

/// End-to-end: a loaded bundle's pattern reaches a real scan through
/// the load -> index -> advisory path.
#[test]
fn bundle_loaded_pattern_reaches_scan_advisories() {
    let payload = BundlePayload::new(
        vec![pattern(&["weak_hash"])],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    let bytes: &'static [u8] = Box::leak(
        write_bundle(&payload, 1)
            .expect("bundle writes")
            .into_boxed_slice(),
    );

    let dir = std::env::temp_dir().join(format!("frensense-bundle-pattern-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let source = "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n";
    std::fs::write(dir.join("app.py"), source).expect("write");
    let mut engine = Engine::new();
    engine.set_corpus_bundle(bytes);
    let advisories = engine.run(&dir.join("app.py")).expect("scan");
    let finding = advisories
        .iter()
        .find(|a| a.tags.iter().any(|t| t == "weak_hash"))
        .expect("weak_hash finding");
    assert_eq!(finding.severity, Severity::Critical, "{finding:?}");
    assert_eq!(finding.observation, "family observation", "{finding:?}");
    assert!(
        finding.tags.iter().any(|t| t == "CWE-79"),
        "{:?}",
        finding.tags
    );
}
