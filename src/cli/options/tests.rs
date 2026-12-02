// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

fn to_args(strs: &[&str]) -> Vec<String> {
    std::iter::once("frensense".to_string())
        .chain(strs.iter().map(|s| s.to_string()))
        .collect()
}

#[test]
fn defaults_and_single_positional() {
    let opts = parse_options(&to_args(&["Cargo.toml"])).expect("parse");
    assert_eq!(opts.format, "text");
    assert_eq!(opts.severity_filter, Some(Severity::Warning));
    assert!(opts.output_path.is_none());
    assert!(!opts.is_strict);
    assert_eq!(opts.paths.len(), 1);
    assert!(opts.paths[0].ends_with("Cargo.toml"));
}

#[test]
fn format_flags_work() {
    let opts = parse_options(&to_args(&["--json"])).expect("parse");
    assert_eq!(opts.format, "json");

    let opts = parse_options(&to_args(&["--sarif"])).expect("parse");
    assert_eq!(opts.format, "sarif");

    let opts = parse_options(&to_args(&["--github"])).expect("parse");
    assert_eq!(opts.format, "github");

    let opts = parse_options(&to_args(&["-f", "sarif"])).expect("parse");
    assert_eq!(opts.format, "sarif");
}

#[test]
fn output_flag_parses() {
    let opts = parse_options(&to_args(&["-o", "report.sarif"])).expect("parse");
    assert_eq!(opts.output_path, Some(PathBuf::from("report.sarif")));

    let opts = parse_options(&to_args(&["--output", "report.json"])).expect("parse");
    assert_eq!(opts.output_path, Some(PathBuf::from("report.json")));
}

#[test]
fn severity_and_language_flags() {
    let opts = parse_options(&to_args(&["-s", "critical", "-l", "typescript"])).expect("parse");
    assert_eq!(opts.severity_filter, Some(Severity::Critical));
    assert!(opts.severity_explicit);
    assert_eq!(opts.language_filter.as_deref(), Some("typescript"));

    let opts =
        parse_options(&to_args(&["--severity", "info", "--language", "rust"])).expect("parse");
    assert_eq!(opts.severity_filter, Some(Severity::Info));
    assert_eq!(opts.language_filter.as_deref(), Some("rust"));
}

/// `--severity` speaks the same six-label vocabulary as corpus metadata
/// and the MCP thresholds; `high` is not a spelling error.
#[test]
fn severity_flag_accepts_every_shared_label() {
    let expected = [
        ("critical", Severity::Critical),
        ("high", Severity::Warning),
        ("medium", Severity::Warning),
        ("warning", Severity::Warning),
        ("low", Severity::Info),
        ("info", Severity::Info),
    ];
    for (label, tier) in expected {
        let opts = parse_options(&to_args(&["--severity", label])).expect("six-label vocabulary");
        assert_eq!(opts.severity_filter, Some(tier), "label `{label}`");
    }
}

#[test]
fn unknown_severity_is_rejected_with_the_accepted_labels() {
    let err = parse_options(&to_args(&["--severity", "highish"])).expect_err("must reject");
    assert!(err.contains("unknown severity level 'highish'"), "{err}");
    assert!(err.contains("critical"), "{err}");
    assert!(err.contains("info"), "{err}");
}

#[test]
fn bundle_flag_parses() {
    let opts = parse_options(&to_args(&["-b", "bundle.frc"])).expect("parse");
    assert_eq!(opts.corpus_bundle_path, Some(PathBuf::from("bundle.frc")));

    let opts = parse_options(&to_args(&["--corpus-bundle", "bundle.frc"])).expect("parse");
    assert_eq!(opts.corpus_bundle_path, Some(PathBuf::from("bundle.frc")));
}

#[test]
fn unknown_flag_rejected() {
    let err = parse_options(&to_args(&["--unknown"])).expect_err("should reject");
    assert!(err.contains("unknown flag: --unknown"));
}

#[test]
fn rule_filter_flags_parse() {
    let opts =
        parse_options(&to_args(&["--disable-rule", "a", "--disable-rule", "b,c"])).expect("parse");
    assert_eq!(opts.disable_rules, vec!["a", "b", "c"]);
    let opts = parse_options(&to_args(&["--only", "x,y"])).expect("parse");
    assert_eq!(opts.only_rules, vec!["x", "y"]);
}

#[test]
fn show_suppressed_flag_parses() {
    let opts = parse_options(&to_args(&["--show-suppressed"])).expect("parse");
    assert!(opts.show_suppressed);
    let opts = parse_options(&to_args(&["Cargo.toml"])).expect("parse");
    assert!(!opts.show_suppressed, "show_suppressed defaults off");
}

#[test]
fn explain_flag_parses() {
    let opts = parse_options(&to_args(&["--explain"])).expect("parse");
    assert!(opts.explain);
    let opts = parse_options(&to_args(&["Cargo.toml"])).expect("parse");
    assert!(!opts.explain);
}

#[test]
fn show_flows_flag_parses() {
    let opts = parse_options(&to_args(&["--show-flows"])).expect("parse");
    assert!(opts.show_flows);
    let opts = parse_options(&to_args(&["Cargo.toml"])).expect("parse");
    assert!(!opts.show_flows, "show_flows defaults to off");
}

#[test]
fn missing_value_rejected() {
    let err = parse_options(&to_args(&["-o"])).expect_err("should reject");
    assert!(err.contains("missing value for -o"));
}

#[test]
fn non_existent_path_rejected() {
    let err = parse_options(&to_args(&["this_file_does_not_exist_at_all.xyz"]))
        .expect_err("should reject");
    assert!(err.contains("does not exist"));
}

#[test]
fn profile_flag_parses() {
    let opts = parse_options(&to_args(&["Cargo.toml"])).expect("parse");
    assert_eq!(opts.profile, crate::Profile::Default);

    let opts = parse_options(&to_args(&["--profile", "recommended", "Cargo.toml"])).expect("parse");
    assert_eq!(opts.profile, crate::Profile::Recommended);

    let opts = parse_options(&to_args(&["-p", "strict", "Cargo.toml"])).expect("parse");
    assert_eq!(opts.profile, crate::Profile::Strict);

    let err = parse_options(&to_args(&["--profile", "invalid", "Cargo.toml"]))
        .expect_err("should reject");
    assert!(err.contains("unknown profile 'invalid'"));
}

#[test]
fn policy_flag_parses_as_separate_mode() {
    let opts = parse_options(&to_args(&["--policy"])).expect("parse");
    assert!(opts.enable_policy);
    assert!(!opts.enable_hygiene);
    assert_eq!(opts.policy_severity_filter(), Some(Severity::Info));

    let explicit = parse_options(&to_args(&["--policy", "--severity", "critical"]))
        .expect("parse explicit floor");
    assert_eq!(explicit.policy_severity_filter(), Some(Severity::Critical));

    let err =
        parse_options(&to_args(&["--policy", "--hygiene"])).expect_err("modes must not combine");
    assert!(err.contains("mutually exclusive"));
}

#[test]
fn hygiene_flag_parses() {
    let opts = parse_options(&to_args(&["--hygiene"])).expect("parse");
    assert!(opts.enable_hygiene);
    assert_eq!(opts.max_complexity, None);
    assert_eq!(opts.hygiene_severity_filter(), Some(Severity::Info));
    assert!(!opts.severity_explicit);

    let opts = parse_options(&to_args(&["Cargo.toml"])).expect("parse");
    assert!(!opts.enable_hygiene);
}

#[test]
fn max_complexity_flag_parses() {
    let opts = parse_options(&to_args(&["--max-complexity", "15"])).expect("parse");
    assert_eq!(opts.max_complexity, Some(15));
    assert!(
        opts.enable_hygiene,
        "setting max-complexity should automatically enable hygiene"
    );

    let err = parse_options(&to_args(&["--max-complexity"])).expect_err("should reject");
    assert!(err.contains("missing value for --max-complexity"));

    let err = parse_options(&to_args(&["--max-complexity", "abc"])).expect_err("should reject");
    assert!(err.contains("must be a positive integer"));
}

#[test]
fn fail_on_incomplete_flag_parses() {
    let opts = parse_options(&to_args(&["--fail-on-incomplete"])).expect("parse");
    assert!(opts.fail_on_incomplete);

    // Must be false by default.
    let opts = parse_options(&to_args(&["Cargo.toml"])).expect("parse");
    assert!(!opts.fail_on_incomplete);
}

#[test]
fn trace_flag_parses() {
    let opts = parse_options(&to_args(&["--trace"])).expect("parse");
    assert!(opts.trace);

    // Must be false by default.
    let opts = parse_options(&to_args(&["Cargo.toml"])).expect("parse");
    assert!(!opts.trace);
}

#[test]
fn profile_output_flag_parses() {
    // Long form
    let opts = parse_options(&to_args(&["--profile-output", "profile.json"])).expect("parse");
    assert_eq!(opts.profile_output, Some(PathBuf::from("profile.json")));
    // Short alias
    let opts = parse_options(&to_args(&["--profile-out", "out.json"])).expect("parse");
    assert_eq!(opts.profile_output, Some(PathBuf::from("out.json")));
}

#[test]
fn profile_flag_with_json_extension_sets_profile_output() {
    // --profile <path.json> must route to profile_output, not precision profile.
    let opts = parse_options(&to_args(&["--profile", "timing.json", "Cargo.toml"])).expect("parse");
    assert_eq!(opts.profile_output, Some(PathBuf::from("timing.json")));
    // The precision profile must remain at its default.
    assert_eq!(opts.profile, crate::Profile::Default);
}
#[test]
fn include_dir_and_no_default_excludes_parse() {
    let opts = parse_options(&to_args(&[
        "--include-dir",
        "cache,build",
        "--include-dir",
        "out",
        "--no-default-excludes",
    ]))
    .expect("options parse");
    assert_eq!(opts.include_dirs, vec!["cache", "build", "out"]);
    assert!(opts.no_default_excludes);
}
