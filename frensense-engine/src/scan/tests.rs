// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for `scan.rs`, kept beside it so the module stays readable.

use super::{FxHashMap, ProgramBuilder, locate_checker_findings, locate_findings, scan_prepared};
use crate::analysis::taint::facts::seeded_tables;
use crate::telemetry::UNLOCATED_FINDING;

const VULNERABLE: &str = "export function wrap () {\n  return (req) => {\n    exec(req)\n  }\n}\n";
const CLEAN: &str = "export function wrap () {\n  return (req) => {\n    noop(1)\n  }\n}\n";

fn unlocated(result: &super::ScanResult) -> usize {
    result
        .telemetry
        .suppressed
        .iter()
        .filter(|s| s.reason == UNLOCATED_FINDING)
        .map(|s| s.count)
        .sum()
}

/// Every sink and checker finding the engine produced is either located
/// or counted as unlocated: `found == located + unlocated`, on a scan
/// that spans several files.
#[test]
fn every_finding_is_located_or_counted() {
    let (config, facts) = seeded_tables(["ts"]);
    let mut builder = ProgramBuilder::new();
    builder.add_file("app/a.ts", CLEAN, "ts", Some(&facts));
    builder.add_file("app/b.ts", VULNERABLE, "ts", Some(&facts));
    builder.add_file("app/c.ts", VULNERABLE, "ts", Some(&facts));
    let result = scan_prepared(&builder.finish(), &config, &facts);

    assert!(!result.findings.is_empty(), "fixture must produce findings");
    assert_eq!(
        result.findings.len() + result.checker.len(),
        result.located.len() + result.located_checker.len() + unlocated(&result),
    );
}

/// A finding whose function has no file entry is counted, not lost.
#[test]
fn finding_without_a_file_is_counted_as_unlocated() {
    let (config, facts) = seeded_tables(["ts"]);
    let mut builder = ProgramBuilder::new();
    builder.add_file("app/b.ts", VULNERABLE, "ts", Some(&facts));
    let result = scan_prepared(&builder.finish(), &config, &facts);
    assert!(!result.findings.is_empty(), "fixture must produce findings");

    let no_files: FxHashMap<String, String> = FxHashMap::default();
    let (located, lost) = locate_findings(&result.findings, &no_files, &no_files);
    assert!(located.is_empty());
    assert_eq!(lost, result.findings.len());

    let (located, lost) = locate_checker_findings(&result.checker, &no_files, &no_files);
    assert!(located.is_empty());
    assert_eq!(lost, result.checker.len());
}

/// A function mapped to a file whose source text is absent is also
/// counted.
#[test]
fn finding_without_source_text_is_counted_as_unlocated() {
    let (config, facts) = seeded_tables(["ts"]);
    let mut builder = ProgramBuilder::new();
    builder.add_file("app/b.ts", VULNERABLE, "ts", Some(&facts));
    let result = scan_prepared(&builder.finish(), &config, &facts);
    assert!(!result.findings.is_empty(), "fixture must produce findings");

    let fn_file: FxHashMap<String, String> = result
        .findings
        .iter()
        .map(|f| (f.function.clone(), "app/b.ts".to_string()))
        .collect();
    let no_source: FxHashMap<String, String> = FxHashMap::default();
    let (located, lost) = locate_findings(&result.findings, &fn_file, &no_source);
    assert!(located.is_empty());
    assert_eq!(lost, result.findings.len());
}
