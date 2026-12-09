// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for the `frensense` binary entry point.

use super::{Mode, parse_bundle_args, parse_explain_args, resolve_mode};

fn argv(rest: &[&str]) -> Vec<String> {
    std::iter::once("frensense".to_string())
        .chain(rest.iter().map(|s| s.to_string()))
        .collect()
}

#[test]
fn explain_subcommand_parses_id_and_bundle() {
    let parsed = parse_explain_args(&argv(&[
        "explain",
        "policy.redirect-challenge",
        "-b",
        "learned.frc",
    ]));
    assert_eq!(
        parsed.id.as_deref(),
        Some("policy.redirect-challenge"),
        "{parsed:?}"
    );
    assert_eq!(
        parsed.bundle.as_deref(),
        Some(std::path::Path::new("learned.frc")),
        "{parsed:?}"
    );
    assert!(!parsed.list, "{parsed:?}");
}

#[test]
fn explain_flag_forms_parse_without_the_subcommand() {
    let rule = parse_explain_args(&argv(&["--explain-rule", "taint.sql-injection"]));
    assert_eq!(rule.id.as_deref(), Some("taint.sql-injection"), "{rule:?}");
    let list = parse_explain_args(&argv(&["--list-rules", "-b", "x.frc"]));
    assert!(list.list, "{list:?}");
    assert_eq!(list.bundle.as_deref(), Some(std::path::Path::new("x.frc")));
}

#[test]
fn explain_bare_and_non_explain_args_parse_empty() {
    let bare = parse_explain_args(&argv(&["explain"]));
    assert_eq!(bare.id, None, "{bare:?}");
    assert!(!bare.list, "{bare:?}");
    let scan = parse_explain_args(&argv(&[".", "--strict"]));
    // A scan path after the program name is not an explain id: the
    // subcommand slot (argv[1]) is where ids are read from.
    assert_eq!(scan.id, None, "{scan:?}");
}

#[test]
fn subcommands_yield_to_a_same_named_path() {
    let mcp = argv(&["mcp"]);
    assert_eq!(resolve_mode(&mcp, &|_| false), Mode::Mcp);
    assert_eq!(resolve_mode(&mcp, &|p| p == "mcp"), Mode::Scan);

    let watch = argv(&["watch"]);
    assert_eq!(resolve_mode(&watch, &|_| false), Mode::Watch);
    assert_eq!(resolve_mode(&watch, &|p| p == "watch"), Mode::Scan);

    let bundle = argv(&["bundle"]);
    assert_eq!(resolve_mode(&bundle, &|_| false), Mode::Bundle);
    assert_eq!(resolve_mode(&bundle, &|p| p == "bundle"), Mode::Scan);

    let lint = argv(&["lint"]);
    assert_eq!(resolve_mode(&lint, &|_| false), Mode::Lint);
    assert_eq!(resolve_mode(&lint, &|p| p == "lint"), Mode::Scan);
}

#[test]
fn lint_arguments_keep_the_subcommand_claimed() {
    // `lint <corpus>` and `lint --help` can only mean the subcommand: a
    // directory named `lint` must not swallow the curation surface.
    assert_eq!(
        resolve_mode(&argv(&["lint", "corpus/targets"]), &|p| p == "lint"),
        Mode::Lint
    );
    assert_eq!(
        resolve_mode(&argv(&["lint", "--help"]), &|p| p == "lint"),
        Mode::Lint
    );
}

#[test]
fn lint_help_is_not_swallowed_by_the_scan_help() {
    // The early `--help` intercept must let `lint --help` through, or the
    // curation flags stay undiscoverable.
    assert!(super::subcommand_owns_help(&argv(&["lint", "--help"])));
    assert!(!super::subcommand_owns_help(&argv(&["bundle", "--help"])));
    assert!(!super::subcommand_owns_help(&argv(&["--help"])));
}

#[test]
fn subcommand_arguments_keep_the_subcommand_claimed() {
    // `watch <path>` and `bundle <corpus>` can only mean the subcommand,
    // whatever paths exist.
    assert_eq!(
        resolve_mode(&argv(&["watch", "src"]), &|p| p == "watch"),
        Mode::Watch
    );
    assert_eq!(
        resolve_mode(&argv(&["bundle", "corpus/"]), &|p| p == "bundle"),
        Mode::Bundle
    );
    assert_eq!(
        resolve_mode(&argv(&["bundle", "info", "x.frc"]), &|p| p == "bundle"),
        Mode::Bundle
    );
}

#[test]
fn mcp_flag_is_the_unambiguous_server_form() {
    assert_eq!(resolve_mode(&argv(&["--mcp"]), &|p| p == "mcp"), Mode::Mcp);
}

#[test]
fn tokens_outside_the_subcommand_slot_are_paths() {
    // Only argv[1] names a subcommand; `frensense . mcp` scans both.
    assert_eq!(resolve_mode(&argv(&[".", "mcp"]), &|_| true), Mode::Scan);
    assert_eq!(resolve_mode(&argv(&["src/mcp"]), &|_| false), Mode::Scan);
    assert_eq!(resolve_mode(&argv(&["."]), &|_| true), Mode::Scan);
}

#[test]
fn lsp_stays_literal_for_editor_integrations() {
    assert_eq!(resolve_mode(&argv(&["lsp"]), &|_| true), Mode::Lsp);
}

fn args(rest: &[&str]) -> Vec<String> {
    std::iter::once("frensense".to_string())
        .chain(std::iter::once("bundle".to_string()))
        .chain(rest.iter().map(|s| s.to_string()))
        .collect()
}

fn paths(
    result: Result<Option<(std::path::PathBuf, std::path::PathBuf)>, String>,
) -> (std::path::PathBuf, std::path::PathBuf) {
    result.expect("parse").expect("expected paths, got help")
}

#[test]
fn bare_bundle_and_help_print_help() {
    assert!(parse_bundle_args(&args(&[])).expect("parse").is_none());
    assert!(
        parse_bundle_args(&args(&["--help"]))
            .expect("parse")
            .is_none()
    );
    assert!(
        parse_bundle_args(&args(&["-c", "dir", "-h"]))
            .expect("parse")
            .is_none()
    );
}

#[test]
fn positional_pair_parses() {
    let (corpus, output) = paths(parse_bundle_args(&args(&["mycorpus", "my.frc"])));
    assert_eq!(corpus, std::path::PathBuf::from("mycorpus"));
    assert_eq!(output, std::path::PathBuf::from("my.frc"));
}

#[test]
fn flag_form_parses() {
    let (corpus, output) = paths(parse_bundle_args(&args(&[
        "-c",
        "corpus/targets",
        "-o",
        "frensense-corpus.frc",
    ])));
    assert_eq!(corpus, std::path::PathBuf::from("corpus/targets"));
    assert_eq!(output, std::path::PathBuf::from("frensense-corpus.frc"));
}

#[test]
fn long_flag_form_parses() {
    let (corpus, output) = paths(parse_bundle_args(&args(&[
        "--corpus", "dir", "--output", "file.frc",
    ])));
    assert_eq!(corpus, std::path::PathBuf::from("dir"));
    assert_eq!(output, std::path::PathBuf::from("file.frc"));
}

#[test]
fn flag_corpus_with_positional_output() {
    let (corpus, output) = paths(parse_bundle_args(&args(&["-c", "dir", "file.frc"])));
    assert_eq!(corpus, std::path::PathBuf::from("dir"));
    assert_eq!(output, std::path::PathBuf::from("file.frc"));
}

#[test]
fn default_output_applies() {
    let (corpus, output) = paths(parse_bundle_args(&args(&["mycorpus"])));
    assert_eq!(corpus, std::path::PathBuf::from("mycorpus"));
    assert_eq!(output, std::path::PathBuf::from("frensense-corpus.frc"));
}

#[test]
fn missing_corpus_is_rejected() {
    let err = parse_bundle_args(&args(&["-o", "file.frc"])).expect_err("reject");
    assert!(err.contains("missing corpus directory"), "{err}");
}

#[test]
fn unknown_flag_is_rejected() {
    let err = parse_bundle_args(&args(&["mycorpus", "--policy", "p.toml"])).expect_err("reject");
    assert!(err.contains("unknown flag: --policy"), "{err}");
}

#[test]
fn missing_flag_value_is_rejected() {
    let err = parse_bundle_args(&args(&["-c"])).expect_err("reject");
    assert!(err.contains("missing value for -c"), "{err}");
}

#[test]
fn duplicate_flag_is_rejected() {
    let err = parse_bundle_args(&args(&["-c", "a", "-c", "b"])).expect_err("reject");
    assert!(err.contains("corpus specified twice"), "{err}");
}

#[test]
fn extra_positional_is_rejected() {
    let err = parse_bundle_args(&args(&["a", "b", "c"])).expect_err("reject");
    assert!(err.contains("unexpected extra argument: c"), "{err}");
}
