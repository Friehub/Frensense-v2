use super::*;
use std::path::Path;
use tempfile::TempDir;

/// A package-scoped family: the sink only arms where `acme-db` is
/// imported, which is what makes the decoy-package variant meaningful.
fn corpus(dir: &TempDir) {
    std::fs::write(
            dir.path().join("q_positive.js"),
            "// [frensense]\n// cwe: CWE-89\n// class: inj.sql\n// package: acme-db\n\
             import acme_db from 'acme-db';\n\
             function h(req) {\n  const q = 'SELECT 1 WHERE a=' + req.query.a;\n  return acme_db.runQuery(q);\n}\n",
        )
        .unwrap();
    std::fs::write(
            dir.path().join("q_negative.js"),
            "import acme_db from 'acme-db';\n\
             function h(req) {\n  return acme_db.runQuery('SELECT 1 WHERE a=?', [req.query.a]);\n}\n",
        )
        .unwrap();
}

fn build(dir: &TempDir, bundle: &Path) {
    let (bytes, _) = crate::builder::build_facts_bundle(dir.path()).unwrap();
    std::fs::write(bundle, bytes).unwrap();
}

#[test]
fn a_built_bundle_replays_its_own_corpus() {
    let dir = TempDir::new().unwrap();
    corpus(&dir);
    let bundle = dir.path().join("out.frc");
    build(&dir, &bundle);
    let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
    assert_eq!(report.failed, 0, "{:?}", report.failures());
    assert!(report.cases.iter().any(|c| c.name == "q:positive"));
    assert!(
        report
            .cases
            .iter()
            .any(|c| c.name.starts_with("q:variant:")),
        "generated variants must run: {:?}",
        report.cases.iter().map(|c| &c.name).collect::<Vec<_>>()
    );
}

#[test]
fn a_recorded_expectation_that_starts_passing_fails() {
    let dir = TempDir::new().unwrap();
    corpus(&dir);
    let bundle = dir.path().join("out.frc");
    build(&dir, &bundle);
    std::fs::write(
        dir.path().join("expected.json"),
        r#"{"cases": {"q:positive": "quiet"}}"#,
    )
    .unwrap();
    let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
    assert_eq!(report.failed, 1, "{:?}", report.failures());
    assert!(
        report.failures()[0].contains("expected.json records `quiet`"),
        "{:?}",
        report.failures()
    );
}

/// A corpus whose family teaches an unrelated sink, so its bundle carries
/// facts but not `q`'s.
fn unrelated(dir: &TempDir) {
    std::fs::write(
            dir.path().join("u_positive.js"),
            "// [frensense]\n// cwe: CWE-89\n// class: inj.sql\n\
             function h(req, db) {\n  const q = 'SELECT 1 WHERE a=' + req.query.a;\n  return db.zzOther(q);\n}\n",
        )
        .unwrap();
    std::fs::write(
        dir.path().join("u_negative.js"),
        "function h(req, db) {\n  return db.zzOther('SELECT 1');\n}\n",
    )
    .unwrap();
}

#[test]
fn a_bundle_that_does_not_contain_the_fact_does_not_verify() {
    let dir = TempDir::new().unwrap();
    corpus(&dir);
    // A bundle built from an unrelated corpus carries facts but not this
    // family's, so its positive stays silent while the corpus claims it
    // alerts.
    let other = TempDir::new().unwrap();
    unrelated(&other);
    let bundle = dir.path().join("other.frc");
    build(&other, &bundle);
    let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
    assert!(report.failed >= 1, "{:?}", report.failures());
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "V002" || d.code == "V001"),
        "a non-separating family must be diagnosed: {:?}",
        report.diagnostics
    );
}

#[test]
fn a_malformed_expectation_file_is_an_error() {
    let dir = TempDir::new().unwrap();
    corpus(&dir);
    let bundle = dir.path().join("out.frc");
    build(&dir, &bundle);
    std::fs::write(dir.path().join("expected.json"), "not json").unwrap();
    assert!(verify(dir.path(), &bundle, &Options::default()).is_err());
}

/// A family whose positive only the embedded default pack flags: the engine's
/// built-in path-traversal taint rule, with no learned fact behind it.
fn builtin_rule(dir: &TempDir) {
    std::fs::write(
        dir.path().join("b_positive.py"),
        "def handle(req):\n    filename = req.args.get('path')\n    return open(filename)\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("b_negative.py"),
        "def handle(req):\n    return open('fixed.txt')\n",
    )
    .unwrap();
}

#[test]
fn the_embedded_pack_is_part_of_the_replayed_tables() {
    let dir = TempDir::new().unwrap();
    builtin_rule(&dir);
    let bundle = dir.path().join("out.frc");
    build(&dir, &bundle);
    let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
    let positive = report
        .cases
        .iter()
        .find(|c| c.name == "b:positive")
        .expect("the family's positive must be replayed");
    assert_eq!(
        positive.observed,
        Expectation::Alerts,
        "the built-in rule must fire during replay: {:?}",
        report.failures()
    );
    assert_eq!(report.failed, 0, "{:?}", report.failures());
}

#[test]
fn renaming_the_binding_keeps_the_fact_but_the_decoy_package_does_not() {
    let dir = TempDir::new().unwrap();
    corpus(&dir);
    let bundle = dir.path().join("out.frc");
    build(&dir, &bundle);
    let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
    let renamed = report
        .cases
        .iter()
        .find(|c| c.name.ends_with(":variant:renamed-vars"));
    let other = report
        .cases
        .iter()
        .find(|c| c.name.ends_with(":variant:other-package"));
    assert!(
        renamed.is_some_and(|c| c.observed == Expectation::Alerts),
        "a renamed binding must still alert: {:?}",
        report.cases
    );
    assert!(
        match other {
            Some(c) => c.observed == Expectation::Quiet,
            None => true,
        },
        "the same call on a decoy package must stay quiet: {:?}",
        report.cases
    );
}
