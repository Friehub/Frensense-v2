use super::*;
use crate::extract::corpus_block::CORPUS_METADATA_HEADER_LINES;
use std::fs;

pub(super) const REGISTRY: &str = r#"{"version":1,"class":[
 {"id":"inj.sql","name":"SQL injection","cwe":"CWE-89","related_cwe":[]},
 {"id":"inj.nosql","name":"NoSQL injection","cwe":"CWE-943","related_cwe":["CWE-89"]},
 {"id":"path.traversal","name":"Path traversal","cwe":"CWE-22","related_cwe":[]}
]}"#;

pub(super) fn good_block() -> String {
    "// [frensense]\n\
     // observation: Request body reaches the raw query API without parameters\n\
     // impact: An attacker can read or modify arbitrary rows in the database\n\
     // improvement: Pass values as bound parameters instead of concatenating\n\
     // cwe: CWE-89\n\
     // severity: high\n\
     // class: inj.sql\n\
     // purpose: knowledge\n\
     // shape: raw driver, concat\n\
     // source: CVE-2024-12345, https://github.com/o/r/security/advisories/1, MIT\n"
        .to_string()
}

pub(super) fn corpus() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("bug_classes.json"), REGISTRY).unwrap();
    d
}

pub(super) fn put(d: &tempfile::TempDir, name: &str, body: &str) {
    fs::write(d.path().join(name), body).unwrap();
}

pub(super) const POS_CODE: &str = "function h(req, db) {\n  const q = 'SELECT * FROM t WHERE id=' + req.body.id;\n  return db.rawQuery(q);\n}\n";
pub(super) const NEG_CODE: &str = "function h(req, db) {\n  return db.rawQuery('SELECT * FROM t WHERE id=?', [req.body.id]);\n}\n";
pub(super) const HELD_POS: &str = "export async function other(ctx) {\n  const sql = `DELETE FROM u WHERE n='${ctx.params.name}'`;\n  await pool.exec(sql);\n}\n";
pub(super) const HELD_NEG: &str = "export async function other(ctx) {\n  await pool.exec('DELETE FROM u WHERE n=$1', [ctx.params.name]);\n}\n";

pub(super) fn full_family(d: &tempfile::TempDir, stem: &str, block: &str) {
    put(
        d,
        &format!("{stem}_positive.js"),
        &format!("{block}{POS_CODE}"),
    );
    put(d, &format!("{stem}_negative.js"), NEG_CODE);
    put(d, &format!("{stem}_heldout_positive.js"), HELD_POS);
    put(d, &format!("{stem}_heldout_negative.js"), HELD_NEG);
}

pub(super) fn lint(d: &tempfile::TempDir, strict_heldout: bool) -> Report {
    run(
        d.path(),
        &Options {
            gate: false,
            require_heldout: strict_heldout,
            ..Options::default()
        },
    )
    .unwrap()
}

pub(super) fn codes(r: &Report) -> Vec<&'static str> {
    r.issues.iter().map(|i| i.code).collect()
}

/// A documented key the bundler's metadata parser reads must not be reported
/// as unknown: the parser and the lint shared no list, so `sanitized-args`,
/// `tier` and `status` were rejected as `M004` while being honoured.
fn documented_key_is_known(key_line: &str) {
    let d = corpus();
    let block = format!("{}// {key_line}\n", good_block());
    full_family(&d, "keyed", &block);
    let r = lint(&d, false);
    assert!(
        !codes(&r).contains(&"M004"),
        "`{key_line}` must be a known key: {}",
        render_text(&r)
    );
}

#[test]
fn sanitized_args_is_a_known_key() {
    documented_key_is_known("sanitized-args: 1");
}

#[test]
fn tier_is_a_known_key() {
    documented_key_is_known("tier: stable");
}

#[test]
fn status_is_a_known_key() {
    documented_key_is_known("status: active");
}

#[test]
fn clean_family_passes() {
    let d = corpus();
    full_family(&d, "sqli_raw", &good_block());
    let r = lint(&d, true);
    assert_eq!(r.errors(), 0, "{}", render_text(&r));
    assert_eq!(r.warnings(), 0, "{}", render_text(&r));
    assert_eq!(r.families.len(), 1);
    assert_eq!(r.families[0].class.as_deref(), Some("inj.sql"));
}

#[test]
fn missing_class_purpose_source_are_errors() {
    let d = corpus();
    let block = "// [frensense]\n\
        // observation: Request body reaches the raw query API without parameters\n\
        // impact: An attacker can read or modify arbitrary rows in the database\n\
        // improvement: Pass values as bound parameters instead of concatenating\n\
        // cwe: CWE-89\n\
        // severity: high\n";
    full_family(&d, "bare", block);
    let c = codes(&lint(&d, false)).join(",");
    for want in ["C001", "C005", "P001"] {
        assert!(c.contains(want), "{c}");
    }
}

#[test]
fn unknown_class_suggests_nearest() {
    let d = corpus();
    full_family(&d, "x", &good_block().replace("inj.sql", "inj.sqll"));
    let r = lint(&d, false);
    let i = r.issues.iter().find(|i| i.code == "C002").unwrap();
    assert!(i.message.contains("inj.sql"), "{}", i.message);
}

#[test]
fn cwe_must_belong_to_class() {
    let d = corpus();
    full_family(&d, "x", &good_block().replace("CWE-89", "CWE-79"));
    assert!(codes(&lint(&d, false)).contains(&"C003"));
    // A related CWE is accepted.
    let d = corpus();
    full_family(
        &d,
        "y",
        &good_block()
            .replace("CWE-89", "CWE-89")
            .replace("inj.sql", "inj.nosql"),
    );
    assert!(!codes(&lint(&d, false)).contains(&"C003"));
}

#[test]
fn typo_in_key_is_reported_with_suggestion() {
    let d = corpus();
    full_family(&d, "x", &good_block().replace("severity:", "serverity:"));
    let r = lint(&d, false);
    let c = codes(&r);
    assert!(c.contains(&"M004") && c.contains(&"M001"), "{c:?}");
    assert!(r
        .issues
        .iter()
        .any(|i| i.code == "M004" && i.message.contains("severity")));
}

#[test]
fn bad_severity_cwe_and_placeholder_text() {
    let d = corpus();
    let b = good_block()
        .replace("severity: high", "severity: scary")
        .replace("cwe: CWE-89", "cwe: 89")
        .replace(
            "Request body reaches the raw query API without parameters",
            "TODO",
        );
    full_family(&d, "x", &b);
    let c = codes(&lint(&d, false));
    for want in ["M002", "M003", "M005"] {
        assert!(c.contains(&want), "{c:?}");
    }
}

#[test]
fn source_formats() {
    let d = corpus();
    full_family(
        &d,
        "a",
        &good_block().replace(
            "CVE-2024-12345, https://github.com/o/r/security/advisories/1, MIT",
            "trust me",
        ),
    );
    assert!(codes(&lint(&d, false)).contains(&"P002"));

    let d = corpus();
    full_family(
        &d,
        "b",
        &good_block().replace(
            "CVE-2024-12345, https://github.com/o/r/security/advisories/1, MIT",
            "synthetic: modeled on the generic driver pattern",
        ),
    );
    let c = codes(&lint(&d, false));
    assert!(!c.iter().any(|c| c.starts_with('P')), "{c:?}");

    let d = corpus();
    full_family(&d, "c", &good_block().replace("MIT\n", "\n"));
    assert!(codes(&lint(&d, false)).contains(&"P003"));
}

#[test]
fn cve_in_stem_must_match_source() {
    let d = corpus();
    full_family(&d, "cve_2023_99999_thing", &good_block());
    assert!(codes(&lint(&d, false)).contains(&"P004"));
    let d = corpus();
    full_family(&d, "cve_2024_12345_thing", &good_block());
    assert!(!codes(&lint(&d, false)).contains(&"P004"));
}

#[test]
fn structure_errors() {
    let d = corpus();
    put(
        &d,
        "lonely_positive.js",
        &format!("{}{POS_CODE}", good_block()),
    );
    assert!(codes(&lint(&d, false)).contains(&"S001"));

    let d = corpus();
    put(&d, "lonely_negative.js", NEG_CODE);
    assert!(codes(&lint(&d, false)).contains(&"S002"));

    let d = corpus();
    put(&d, "orphan_heldout_positive.js", HELD_POS);
    assert!(codes(&lint(&d, false)).contains(&"S003"));

    let d = corpus();
    put(&d, "p_positive.js", &format!("{}{POS_CODE}", good_block()));
    put(&d, "p_negative.js", NEG_CODE);
    let r = lint(&d, false);
    assert!(r
        .issues
        .iter()
        .any(|i| i.code == "S004" && i.level == Level::Warn));
    let r = lint(&d, true);
    assert!(r
        .issues
        .iter()
        .any(|i| i.code == "S004" && i.level == Level::Error));
}

#[test]
fn metadata_block_only_on_training_positive() {
    let d = corpus();
    full_family(&d, "x", &good_block());
    put(&d, "x_negative.js", &format!("{}{NEG_CODE}", good_block()));
    put(
        &d,
        "x_heldout_positive.js",
        &format!("{}{HELD_POS}", good_block()),
    );
    let n = codes(&lint(&d, false))
        .iter()
        .filter(|c| **c == "S010")
        .count();
    assert_eq!(n, 2);
}

#[test]
fn positive_without_block_or_with_late_block() {
    let d = corpus();
    put(&d, "x_positive.js", POS_CODE);
    put(&d, "x_negative.js", NEG_CODE);
    assert!(codes(&lint(&d, false)).contains(&"S012"));

    let d = corpus();
    let late = format!(
        "{}{}",
        "// filler\n".repeat(CORPUS_METADATA_HEADER_LINES + 5) + POS_CODE,
        good_block()
    );
    put(&d, "x_positive.js", &late);
    put(&d, "x_negative.js", NEG_CODE);
    assert!(codes(&lint(&d, false)).contains(&"S013"));
}

#[test]
fn same_stem_in_two_languages() {
    let d = corpus();
    full_family(&d, "x", &good_block());
    put(&d, "x_positive.py", &good_block().replace("//", "#"));
    put(&d, "x_negative.py", "def f():\n    pass\n");
    assert!(codes(&lint(&d, false)).contains(&"S006"));
}

#[test]
fn tautological_pair_is_rejected() {
    let d = corpus();
    put(&d, "t_positive.js", &format!("{}{POS_CODE}", good_block()));
    put(&d, "t_negative.js", &format!("// fixed\n{POS_CODE}"));
    assert!(codes(&lint(&d, false)).contains(&"D003"));
}

#[test]
fn heldout_copy_is_rejected() {
    let d = corpus();
    full_family(&d, "x", &good_block());
    put(&d, "x_heldout_positive.js", POS_CODE);
    assert!(codes(&lint(&d, false)).contains(&"D004"));
}

#[test]
fn near_duplicate_families_in_one_class() {
    let d = corpus();
    let code =
        "function h(a) {\n  parse(a);\n  trim(a);\n  split(a);\n  lower(a);\n  rawQuery(a);\n}\n";
    for stem in ["one", "two"] {
        put(
            &d,
            &format!("{stem}_positive.js"),
            &format!("{}{code}", good_block()),
        );
        put(
            &d,
            &format!("{stem}_negative.js"),
            "function h(a) { return 1; }\n",
        );
    }
    let r = lint(&d, false);
    let c = codes(&r);
    assert!(c.contains(&"D001") && c.contains(&"D002"), "{c:?}");
}

#[test]
fn different_classes_may_share_calls() {
    let d = corpus();
    let code =
        "function h(a) {\n  parse(a);\n  trim(a);\n  split(a);\n  lower(a);\n  rawQuery(a);\n}\n";
    put(&d, "one_positive.js", &format!("{}{code}", good_block()));
    put(&d, "one_negative.js", "function h(a) { return 1; }\n");
    put(
        &d,
        "two_positive.js",
        &format!("{}{code}", good_block().replace("inj.sql", "inj.nosql")),
    );
    put(&d, "two_negative.js", "function h(a) { return 1; }\n");
    let c = codes(&lint(&d, false));
    assert!(!c.contains(&"D001") && !c.contains(&"D002"), "{c:?}");
}

#[test]
fn generic_trigger_needs_package() {
    let d = corpus();
    full_family(&d, "x", &format!("{}// check-call: send\n", good_block()));
    assert!(codes(&lint(&d, false)).contains(&"E040"));
    let d = corpus();
    full_family(
        &d,
        "y",
        &format!("{}// check-call: send\n// package: mailer\n", good_block()),
    );
    assert!(!codes(&lint(&d, false)).contains(&"E040"));
}

#[test]
fn synthetic_trigger_name_warns() {
    let d = corpus();
    full_family(
        &d,
        "x",
        &format!(
            "{}// check-call: vulnerableSend\n// package: mailer\n",
            good_block()
        ),
    );
    assert!(codes(&lint(&d, false)).contains(&"D005"));
}

#[test]
fn missing_registry_is_a_hard_error() {
    let d = tempfile::tempdir().unwrap();
    assert!(run(d.path(), &Options::default()).is_err());
}

#[test]
fn coverage_counts_only_clean_families() {
    let d = corpus();
    full_family(&d, "ok", &good_block());
    put(
        &d,
        "bad_positive.js",
        &format!("{}{POS_CODE}", good_block()),
    );
    let r = lint(&d, false);
    let t = coverage_table(&r);
    assert!(
        t.contains("inj.sql | JavaScript | 1 / 1 / 1")
            || t.contains("inj.sql | javascript | 1 / 1 / 1"),
        "{t}"
    );
}

#[test]
fn cli_exit_codes() {
    let d = corpus();
    full_family(&d, "ok", &good_block());
    let args = |extra: &[&str]| -> Vec<String> {
        std::iter::once(d.path().to_str().unwrap().to_string())
            .chain(extra.iter().map(|s| s.to_string()))
            .collect()
    };
    assert_eq!(cli(&args(&["--no-gate"])), 0);
    assert_eq!(cli(&args(&["--bogus"])), 2);
    put(
        &d,
        "bad_positive.js",
        &format!("{}{POS_CODE}", good_block()),
    );
    assert_eq!(cli(&args(&["--no-gate"])), 1);
}

#[test]
fn every_positive_is_linted_and_must_agree() {
    let d = corpus();
    full_family(&d, "multi", &good_block());
    // A second positive with a different class and no source.
    let second = good_block().replace("inj.sql", "inj.nosql").replace(
        "// source: CVE-2024-12345, https://github.com/o/r/security/advisories/1, MIT\n",
        "",
    );
    put(&d, "multi_positive_b.js", &format!("{second}{POS_CODE}"));
    let r = lint(&d, false);
    let c = codes(&r);
    assert!(c.contains(&"M008") && c.contains(&"P001"), "{c:?}");
    assert!(r
        .issues
        .iter()
        .any(|i| i.code == "P001" && i.file.as_deref().is_some_and(|f| f.contains("positive_b"))));
}

#[test]
fn renamed_copy_is_a_structural_clone() {
    let d = corpus();
    let a = "function handle(req, db) {\n  const q = 'SELECT * FROM t WHERE id=' + req.body.id;\n  const rows = db.rawQuery(q);\n  if (rows.length > 0) { return rows[0]; }\n  return null;\n}\n";
    let b = "function serve(request, conn) {\n  const sql = 'SELECT * FROM u WHERE name=' + request.body.name;\n  const out = conn.rawQuery(sql);\n  if (out.length > 0) { return out[0]; }\n  return null;\n}\n";
    put(&d, "one_positive.js", &format!("{}{a}", good_block()));
    put(&d, "one_negative.js", "function h() { return 1; }\n");
    put(
        &d,
        "two_positive.js",
        &format!(
            "{}{b}",
            good_block().replace("raw driver, concat", "template literal")
        ),
    );
    put(&d, "two_negative.js", "function h() { return 2; }\n");
    let c = codes(&lint(&d, false));
    assert!(c.contains(&"D008"), "{c:?}");
    assert!(!c.contains(&"D002"), "shape tags differ: {c:?}");
}
