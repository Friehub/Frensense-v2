// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for `reporting.rs`, kept beside it so the module stays readable.

use super::*;
use crate::policy::{Coverage, UnresolvedSite};

fn coverage(unresolved: &[(&str, u32, &str)]) -> Coverage {
    Coverage {
        unresolved_sites: unresolved.len(),
        unresolved_sample: unresolved
            .iter()
            .map(|(file, line, sink)| UnresolvedSite {
                file: (*file).to_string(),
                line: *line,
                sink: (*sink).to_string(),
            })
            .collect(),
        ..Coverage::default()
    }
}

/// An undecided site is named with its location: a count alone leaves the
/// reader nothing to open, which was the quiet half of this report.
#[test]
fn undecided_sites_are_listed_with_their_locations() {
    let block = knowledge_gap_block(
        &[],
        &coverage(&[("a.py", 12, "conn.execute"), ("b.ts", 3, "eval")]),
        &[],
    )
    .expect("undecided sites print a block");
    assert!(
        block.contains("Undecided Sinks:    2 sink site(s) reached no verdict"),
        "{block}"
    );
    assert!(block.contains("a.py:12"), "{block}");
    assert!(block.contains("b.ts:3"), "{block}");
    assert!(
        !block.contains("Knowledge Gaps"),
        "no call section without gaps: {block}"
    );
    assert!(
        !block.contains(BUNDLES_URL),
        "the bundle teaches calls, not sites: {block}"
    );
}

/// A site reads relative to what was scanned: the checkout prefix is the
/// part the reader already knows, and printing it pushes the sink off the
/// row. A file scanned on its own shows its name.
#[test]
fn sites_are_shown_relative_to_the_scan_target() {
    let root = std::path::PathBuf::from("/work/repo");
    let coverage = Coverage {
        unresolved_sites: 1,
        unresolved_sample: vec![UnresolvedSite {
            file: "/work/repo/src/app.py".to_string(),
            line: 7,
            sink: "execute".to_string(),
        }],
        ..Coverage::default()
    };
    let block = knowledge_gap_block(&[], &coverage, std::slice::from_ref(&root))
        .expect("an undecided site prints a block");
    assert!(block.contains("  - src/app.py:7  execute"), "{block}");
    assert!(
        !block.contains("/work/repo"),
        "the root is not repeated: {block}"
    );

    let one = std::path::PathBuf::from("/work/repo/src/app.py");
    let block = knowledge_gap_block(&[], &coverage, &[one]).expect("a file target still prints");
    assert!(block.contains("  - app.py:7  execute"), "{block}");
}

/// The block is a sample, not an inventory: a tree with dozens of
/// undecided sites lists the first `REPORT_SAMPLE` and counts the rest.
#[test]
fn the_undecided_list_is_bounded_and_counts_the_rest() {
    let sites: Vec<(&str, u32, &str)> = (0..10).map(|i| ("app.py", i + 1, "execute")).collect();
    let block = knowledge_gap_block(&[], &coverage(&sites), &[]).expect("a block");
    assert_eq!(
        block.matches("  - app.py:").count(),
        frensense_engine::telemetry::REPORT_SAMPLE,
        "{block}"
    );
    assert!(
        block.contains("(+2 more; `--explain` lists them)"),
        "{block}"
    );
}

/// A run that decided every site and assumed nothing prints nothing: the
/// summary's own lines already say the scan found nothing.
#[test]
fn a_scan_that_stopped_at_nothing_prints_no_block() {
    assert!(knowledge_gap_block(&[], &Coverage::default(), &[]).is_none());
}
