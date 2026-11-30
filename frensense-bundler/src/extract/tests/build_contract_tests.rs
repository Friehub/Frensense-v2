// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The build's own contract checks: a declared class must exist in the
//! registry (the sink role and the report card are keyed by it), so a typo
//! fails the build instead of shipping facts nothing can classify.

use super::prelude::*;

fn registry(dir: &TempDir, classes: &str) {
    fs::write(
        dir.path().join("bug_classes.json"),
        format!("{{\"class\":[{classes}]}}"),
    )
    .unwrap();
}

const KNOWN: &str = r#"{"id":"inj.sql","name":"SQL injection","cwe":"CWE-89"}"#;

fn pair(dir: &TempDir, block: &str) {
    fs::write(
        dir.path().join("q_positive.js"),
        format!(
            "{block}function h(req, db) {{\n  const q = 'SELECT 1 WHERE a=' + req.query.a;\n  return db.runQuery(q);\n}}\n"
        ),
    )
    .unwrap();
    fs::write(
        dir.path().join("q_negative.js"),
        "function h(req, db) {\n  return db.runQuery('SELECT 1 WHERE a=?', [req.query.a]);\n}\n",
    )
    .unwrap();
}

#[test]
fn an_unknown_declared_class_fails_the_build() {
    let dir = TempDir::new().unwrap();
    registry(&dir, KNOWN);
    pair(&dir, "// [frensense]\n// class: inj.nope\n");
    let err = crate::builder::build_facts_bundle(dir.path()).unwrap_err();
    assert!(
        err.contains("unknown bug class") && err.contains("inj.nope"),
        "{err}"
    );
}

#[test]
fn a_declared_class_from_the_registry_builds() {
    let dir = TempDir::new().unwrap();
    registry(&dir, KNOWN);
    pair(&dir, "// [frensense]\n// class: inj.sql\n");
    assert!(crate::builder::build_facts_bundle(dir.path()).is_ok());
}

#[test]
fn a_corpus_without_a_registry_still_builds() {
    let dir = TempDir::new().unwrap();
    pair(&dir, "// [frensense]\n// cwe: CWE-89\n");
    assert!(crate::builder::build_facts_bundle(dir.path()).is_ok());
}
