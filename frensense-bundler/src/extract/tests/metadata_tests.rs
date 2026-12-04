// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! `[frensense]` advisory metadata: parsing from positive comment
//! blocks (both comment syntaxes) and baking into the `.frc` payload as
//! `BundlePattern` entries.

use super::prelude::*;
use crate::extract::corpus_block::CORPUS_METADATA_HEADER_LINES;

const TS_BLOCK: &str = r#"// [frensense]
// observation: User data reaches the sink unescaped.
// impact: Stored XSS against every viewer of the record.
// improvement: Escape on render with the framework's auto-escaping.
// cwe: CWE-79
// class: inj.sql
// cvss: 7.4
// owasp: A03:2021
// severity: High

export function handle(req: any, api: any) {
  const q = 'q=' + req.query.q;
  return api.runQuery(q);
}
"#;

#[test]
fn parse_full_block_all_fields() {
    let meta = FamilyMetadata::parse(TS_BLOCK, "ts", CORPUS_METADATA_HEADER_LINES);
    assert_eq!(
        meta.observation.as_deref(),
        Some("User data reaches the sink unescaped.")
    );
    assert_eq!(
        meta.impact.as_deref(),
        Some("Stored XSS against every viewer of the record.")
    );
    assert_eq!(
        meta.improvement.as_deref(),
        Some("Escape on render with the framework's auto-escaping.")
    );
    assert_eq!(meta.cwe.as_deref(), Some("CWE-79"));
    assert_eq!(meta.cvss, Some(7.4));
    assert_eq!(meta.owasp.as_deref(), Some("A03:2021"));
    assert_eq!(meta.severity.as_deref(), Some("High"));
}

#[test]
fn parse_python_hash_comments() {
    let src = "# [frensense]\n# observation: Exec runs user input.\n# severity: Critical\n\ndef h():\n    pass\n";
    let meta = FamilyMetadata::parse(src, "py", CORPUS_METADATA_HEADER_LINES);
    assert_eq!(meta.observation.as_deref(), Some("Exec runs user input."));
    assert_eq!(meta.severity.as_deref(), Some("Critical"));
    assert_eq!(meta.impact, None);
}

#[test]
fn no_block_yields_default() {
    let meta = FamilyMetadata::parse(
        "export function h() {}\n",
        "ts",
        CORPUS_METADATA_HEADER_LINES,
    );
    assert_eq!(meta, FamilyMetadata::default());
}

#[test]
fn block_must_open_with_marker() {
    // Comment lines WITHOUT the [frensense] opener must not be parsed.
    let src = "// observation: not in a block\nexport function h() {}\n";
    assert_eq!(
        FamilyMetadata::parse(src, "ts", CORPUS_METADATA_HEADER_LINES),
        FamilyMetadata::default()
    );
}

#[test]
fn non_comment_line_closes_block() {
    // The block ends at the first non-comment line; a later `key: value`
    // in a second comment run must not leak into the first block.
    let src = "// [frensense]\n// severity: High\n\nexport function h() {}\n// severity: Low\n";
    let meta = FamilyMetadata::parse(src, "ts", CORPUS_METADATA_HEADER_LINES);
    assert_eq!(meta.severity.as_deref(), Some("High"));
}

#[test]
fn metadata_survives_bundle_roundtrip() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("adv_positive.ts"), TS_BLOCK).unwrap();
    fs::write(
        dir.path().join("adv_negative.ts"),
        "export function handle(req: any, api: any) {\n  return api.runQuery('q=?', [req.query.q]);\n}\n",
    )
    .unwrap();

    let families = group_families(dir.path()).unwrap();
    assert_eq!(families[0].id, "adv");
    assert_eq!(families[0].metadata.cwe.as_deref(), Some("CWE-79"));

    let (bytes, _) = crate::builder::build_facts_bundle(dir.path()).unwrap();
    let loaded = crate::format::load_bundle(&bytes).unwrap();
    let pat = loaded
        .patterns
        .iter()
        .find(|p| p.id == "adv")
        .expect("family pattern in bundle");
    assert_eq!(
        pat.observation.as_deref(),
        Some("User data reaches the sink unescaped.")
    );
    assert_eq!(pat.cwe.as_deref(), Some("CWE-79"));
    assert_eq!(pat.cvss, Some(7.4));
    assert_eq!(pat.severity.as_deref(), Some("High"));
}

/// A family the gate learned nothing from ships no pattern: a pattern is
/// the advisory join for the findings its `rules` cause, and this family
/// causes none.
#[test]
fn family_that_teaches_nothing_ships_no_pattern() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("bare_positive.ts"),
        "export function h(req: any) { return req; }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("bare_negative.ts"),
        "export function h() { return 1; }\n",
    )
    .unwrap();

    let (bytes, _) = crate::builder::build_facts_bundle(dir.path()).unwrap();
    let loaded = crate::format::load_bundle(&bytes).unwrap();
    assert!(
        loaded.patterns.is_empty(),
        "nothing was learned, so nothing should carry a report card: {:?}",
        loaded
            .patterns
            .iter()
            .map(|p| p.id.clone())
            .collect::<Vec<_>>()
    );
}
