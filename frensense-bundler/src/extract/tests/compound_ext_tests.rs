// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Compound registered extensions: an Angular template is claimed as
//! `component.html`, so asking the registry for `.html` dropped the whole
//! family and the build wrote an empty bundle as if it had worked.

use super::prelude::*;

fn angular_pair(dir: &TempDir) {
    fs::write(
        dir.path().join("hero_positive.component.html"),
        "<!--\n[frensense]\nobservation: Sanitizer bypass on a rendered value.\n\
         impact: XSS for every viewer of the component.\n\
         improvement: Keep the binding sanitized.\n\
         cwe: CWE-79\nclass: web.xss\nseverity: high\npurpose: knowledge\n\
         shape: inline template bypass\n\
         source: CVE-2024-00000, https://example.test/advisory, MIT\n-->\n\
         <div [innerHTML]=\"san.bypassSecurityTrustHtml(process.argv[2])\"></div>\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("hero_negative.component.html"),
        "<div [innerHTML]=\"'static'\"></div>\n",
    )
    .unwrap();
}

#[test]
fn an_angular_template_family_groups_on_its_compound_extension() {
    let dir = TempDir::new().unwrap();
    angular_pair(&dir);
    let families = group_families(dir.path()).unwrap();
    assert_eq!(families.len(), 1, "the template family must group");
    let f = &families[0];
    assert_eq!(f.id, "hero");
    assert_eq!(f.positives[0].2, "component.html");
    assert_eq!(
        f.language(),
        Some("typescript"),
        "an Angular template's facts live in the typescript section"
    );
    assert_eq!(f.metadata.class.as_deref(), Some("web.xss"));
    assert_eq!(f.metadata.cwe.as_deref(), Some("CWE-79"));
    assert_eq!(f.metadata.severity.as_deref(), Some("high"));
}

#[test]
fn a_template_family_reaches_the_gate() {
    let dir = TempDir::new().unwrap();
    angular_pair(&dir);
    let families = group_families(dir.path()).unwrap();
    let (config, table) = super::source_tests::all_ext_tables();
    // The point is that lowering runs under the template's language at
    // all; whether the pack already covers the sink is the family's
    // business (PU001 in lint).
    let prepared = PreparedFamily::new(&families[0], &table).expect("prepare the template");
    let _ = prepared.alert_flags(&config, &table);
}

#[test]
fn a_corpus_that_groups_nothing_fails_the_build() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("notes.md"), "# nothing to learn\n").unwrap();
    let err = crate::builder::build_facts_bundle(dir.path()).unwrap_err();
    assert!(
        err.contains("groups no families"),
        "an empty corpus must fail the build, not write an empty bundle: {err}"
    );
}
