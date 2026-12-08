// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;
use frensense_engine::analysis::forward::SinkAlert;
use frensense_lang::severity::SinkRole;
use std::path::Path;

fn finding(
    label: Option<&str>,
    role: SinkRole,
    class: FindingClass,
    verdict: BackwardVerdict,
) -> SinkFinding {
    SinkFinding::builder()
        .function("handler")
        .sink("count")
        .verdict(verdict)
        .finding_class(class)
        .role(role)
        .label(label.map(str::to_string))
        .alert(Some(SinkAlert {
            sink: "count".to_string(),
            slot: 0,
            function: "handler".to_string(),
            class,
        }))
        .build()
}

#[test]
fn unclassified_sink_class_is_not_reported() {
    // No label, no role that pins a class: the report would only say
    // "untrusted data reaches a sensitive operation".
    assert!(!reports_finding(&finding(
        None,
        SinkRole::Other,
        FindingClass::Injection,
        BackwardVerdict::Vulnerable,
    )));
    assert!(!reports_finding(&finding(
        Some("other"),
        SinkRole::Other,
        FindingClass::Injection,
        BackwardVerdict::Vulnerable,
    )));
    // Bare Execution spans command/SQL/code: generic "injection".
    assert!(!reports_finding(&finding(
        None,
        SinkRole::Execution,
        FindingClass::Injection,
        BackwardVerdict::Vulnerable,
    )));
}

#[test]
fn classified_sinks_still_report() {
    for (label, role) in [
        (Some("ssrf"), SinkRole::Execution),
        (Some("traversal"), SinkRole::Resource),
        (None, SinkRole::Xss),
    ] {
        assert!(
            reports_finding(&finding(
                label,
                role,
                FindingClass::Injection,
                BackwardVerdict::Vulnerable,
            )),
            "{label:?}/{role:?} names a class and must report"
        );
    }
    // Idor is its own class (CWE-639) even without a sink label.
    assert!(reports_finding(&finding(
        None,
        SinkRole::Other,
        FindingClass::Idor,
        BackwardVerdict::Vulnerable,
    )));
}

#[test]
fn verdict_and_alert_still_gate_first() {
    assert!(!reports_finding(&finding(
        Some("sql"),
        SinkRole::Execution,
        FindingClass::Injection,
        BackwardVerdict::Unknown,
    )));
}

fn mock_advisory(tier: RuleTier, severity: Severity) -> Advisory {
    Advisory::bare(
        "test_finding",
        severity,
        crate::FileId(1),
        Path::new("test.py"),
        "test observation",
    )
    .with_tier(tier)
    .with_confidence(1.0)
}

#[test]
fn default_profile_hides_hygiene_and_tracks_count() {
    let advisories = vec![
        mock_advisory(RuleTier::Stable, Severity::Warning),
        mock_advisory(RuleTier::Hygiene, Severity::Warning),
        mock_advisory(RuleTier::Hygiene, Severity::Warning),
    ];

    let (reported, hidden) = apply_with_profile(advisories, 0.0, None, Profile::Default);
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].tier, RuleTier::Stable);
    assert_eq!(hidden.get(&RuleTier::Hygiene), Some(&2));
    assert_eq!(hidden.get(&RuleTier::Stable), None);
}

#[test]
fn strict_profile_includes_hygiene() {
    let advisories = vec![
        mock_advisory(RuleTier::Stable, Severity::Warning),
        mock_advisory(RuleTier::Hygiene, Severity::Warning),
    ];

    let (reported, hidden) = apply_with_profile(advisories, 0.0, None, Profile::Strict);
    assert_eq!(reported.len(), 2);
    assert!(hidden.is_empty());
}

#[test]
fn recommended_profile_includes_beta_only() {
    let advisories = vec![
        mock_advisory(RuleTier::Stable, Severity::Warning),
        mock_advisory(RuleTier::Beta, Severity::Warning),
        mock_advisory(RuleTier::Experimental, Severity::Warning),
        mock_advisory(RuleTier::Hygiene, Severity::Warning),
    ];

    let (reported, hidden) = apply_with_profile(advisories, 0.0, None, Profile::Recommended);
    assert_eq!(reported.len(), 2);
    assert_eq!(hidden.get(&RuleTier::Experimental), Some(&1));
    assert_eq!(hidden.get(&RuleTier::Hygiene), Some(&1));
}

#[test]
fn hygiene_flag_is_health_only() {
    let mut policy = mock_advisory(RuleTier::Hygiene, Severity::Warning);
    policy.tags.push("policy_finding".to_string());
    let advisories = vec![
        mock_advisory(RuleTier::Stable, Severity::Warning),
        mock_advisory(RuleTier::Beta, Severity::Warning),
        mock_advisory(RuleTier::Experimental, Severity::Warning),
        mock_advisory(RuleTier::Hygiene, Severity::Warning),
        policy,
    ];

    let (reported, hidden) =
        apply_with_profile_and_hygiene(advisories, 0.0, None, Profile::Default, true);
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].tier, RuleTier::Hygiene);
    assert_eq!(hidden.get(&RuleTier::Stable), Some(&1));
    assert_eq!(hidden.get(&RuleTier::Beta), Some(&1));
    assert_eq!(hidden.get(&RuleTier::Experimental), Some(&1));
    assert_eq!(hidden.get(&RuleTier::Hygiene), Some(&1));
}

#[test]
fn policy_mode_excludes_normal_security_and_health() {
    let mut policy = mock_advisory(RuleTier::Stable, Severity::Info);
    policy.tags.push("policy_finding".to_string());
    let security = mock_advisory(RuleTier::Stable, Severity::Info);
    let health = mock_advisory(RuleTier::Hygiene, Severity::Info);

    let (reported, _, _, _) = apply_with_profile_modes_counted(
        vec![policy, security, health],
        0.0,
        SeverityFloors {
            security: Some(Severity::Warning),
            hygiene: None,
            policy: Some(Severity::Info),
        },
        Profile::Default,
        false,
        true,
    );

    assert_eq!(reported.len(), 1);
    assert!(reported[0].tags.iter().any(|tag| tag == "policy_finding"));

    let mut policy = mock_advisory(RuleTier::Stable, Severity::Warning);
    policy.tags.push("policy_finding".to_string());
    let (reported, _, _, _) = apply_with_profile_modes_counted(
        vec![policy],
        0.0,
        SeverityFloors::default(),
        Profile::Strict,
        false,
        false,
    );
    assert!(
        reported.is_empty(),
        "strict security mode must keep policy in its separate mode"
    );
}

#[test]
fn hygiene_flag_reports_low_hygiene_without_lowering_other_tiers() {
    let advisories = vec![
        mock_advisory(RuleTier::Stable, Severity::Info),
        mock_advisory(RuleTier::Hygiene, Severity::Info),
    ];

    let (reported, hidden, _, below_severity) = apply_with_profile_and_hygiene_counted_with_floor(
        advisories,
        0.0,
        Some(Severity::Warning),
        Some(Severity::Info),
        Some(Severity::Warning),
        Profile::Default,
        true,
    );

    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].tier, RuleTier::Hygiene);
    assert_eq!(hidden.get(&RuleTier::Stable), Some(&1));
    assert_eq!(below_severity, 0);
}

use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// Scan a throwaway directory through the real `Engine`, so the fixture
/// exercises the same fact tables the product does.
fn coverage_for(files: &[(&str, &str)]) -> Coverage {
    let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("frensense-coverage-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    for (name, source) in files {
        std::fs::write(dir.join(name), source).expect("write fixture");
    }
    let mut engine = crate::Engine::new();
    engine.run(&dir).expect("scan");
    let coverage = engine.take_coverage();
    let _ = std::fs::remove_dir_all(&dir);
    coverage
}

const SINK: &str = "from flask import request\nimport os\n\n\ndef handler():\n    os.system(request.args.get(\"cmd\"))\n";

#[test]
fn a_file_with_a_sink_is_recognized() {
    let coverage = coverage_for(&[("sink.py", SINK)]);
    assert!(coverage.recognized_anything(), "{coverage:?}");
    assert_eq!(coverage.files_found, 1);
    assert_eq!(coverage.files_analyzed, 1);
    assert_eq!(coverage.files_with_sink_sites, 1);
    assert_eq!(coverage.files_without_sink_sites, 0);
    assert!(coverage.no_sink_files.is_empty());
    assert!(coverage.sink_sites >= 1);
}

#[test]
fn a_file_without_a_sink_is_named_as_unrecognized() {
    let coverage = coverage_for(&[
        ("sink.py", SINK),
        ("models.py", "class User:\n    name: str = \"\"\n"),
    ]);
    assert_eq!(coverage.files_found, 2);
    assert_eq!(coverage.files_analyzed, 2);
    assert_eq!(coverage.files_with_sink_sites, 1);
    assert_eq!(coverage.files_without_sink_sites, 1);
    assert!(
        coverage
            .no_sink_files
            .iter()
            .all(|p| p.ends_with("models.py")),
        "{coverage:?}"
    );
}

#[test]
fn a_sanitized_sink_still_counts_as_recognized() {
    // Recognition is not detection: the engine inspected this sink and
    // decided no attacker source reaches it. That is a conclusion, and
    // the file must not be reported as blind.
    let coverage = coverage_for(&[(
        "sanitized.py",
        "import os\n\n\ndef handler():\n    os.system(\"echo hi\")\n",
    )]);
    assert!(coverage.recognized_anything(), "{coverage:?}");
    assert_eq!(coverage.files_without_sink_sites, 0);
}

#[test]
fn an_unsupported_language_is_counted_but_not_scanned() {
    // The denominator: a 1-of-2 scan must not report itself as 1/1.
    let coverage = coverage_for(&[("sink.py", SINK), ("worker.rb", "puts 'hello'\n")]);
    assert_eq!(coverage.files_found, 2, "{coverage:?}");
    assert_eq!(coverage.files_analyzed, 1);
    assert_eq!(coverage.files_unsupported, 1);
    assert_eq!(coverage.files_not_analyzed(), 1);
}

#[test]
fn merge_unions_samples_and_sums_counts() {
    let mut a = Coverage {
        files_found: 1,
        files_analyzed: 1,
        files_with_sink_sites: 1,
        sink_sites: 2,
        ..Coverage::default()
    };
    let b = Coverage {
        files_found: 2,
        files_analyzed: 1,
        files_failed: 1,
        files_without_sink_sites: 1,
        no_sink_files: vec!["b.py".into()],
        unresolved_sites: 1,
        unresolved_sample: vec![UnresolvedSite {
            file: "b.py".into(),
            line: 3,
            sink: "eval".into(),
        }],
        ..Coverage::default()
    };
    a.merge(b);
    assert_eq!(a.files_found, 3);
    assert_eq!(a.files_analyzed, 2);
    assert_eq!(a.files_not_analyzed(), 1);
    assert_eq!(a.sink_sites, 2);
    assert_eq!(a.files_without_sink_sites, 1);
    assert_eq!(a.no_sink_files, vec!["b.py".to_string()]);
    assert!(!a.fully_resolved());
}
/// #172: files the exclusion rules skipped join the denominator and count
/// as not analyzed; dependency directories are listed but not counted.
#[test]
fn excluded_source_files_count_as_not_analyzed() {
    let excluded = vec![
        ExcludedPath {
            path: "p/cache".into(),
            reason: "dir:cache".into(),
            source_files: Some(4),
        },
        ExcludedPath {
            path: "p/big.py".into(),
            reason: "size>500k".into(),
            source_files: Some(1),
        },
        ExcludedPath {
            path: "p/node_modules".into(),
            reason: "dir:node_modules".into(),
            source_files: None,
        },
    ];
    let detail = Exclusions::from_paths(&excluded);
    let coverage = coverage_for(&[("a.py", "x = 1\n")]).with_excluded(&excluded);
    assert_eq!(coverage.files_excluded(), 5);
    assert_eq!(coverage.files_not_analyzed(), 5);
    assert_eq!(coverage.files_found, 6);
    assert_eq!(detail.files_excluded, 5);
    assert_eq!(detail.by_reason.len(), 3);
    assert_eq!(detail.sample.len(), 3);
    assert_eq!(detail.sample[2].reason, "dir:node_modules");
}
