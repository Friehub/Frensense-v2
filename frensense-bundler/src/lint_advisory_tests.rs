// Advisory-index and class-coverage lint tests: they share the corpus helpers
// of `lint_tests`, which is where a family is written and linted.

use super::tests::{codes, corpus, full_family, good_block, lint, put, NEG_CODE, POS_CODE};
use super::*;
use std::fs;
use std::path::PathBuf;

fn index(d: &tempfile::TempDir, body: &str) -> PathBuf {
    let p = d.path().join("advisories.json");
    fs::write(&p, body).unwrap();
    p
}

fn lint_with(d: &tempfile::TempDir, adv: PathBuf) -> Report {
    run(
        d.path(),
        &Options {
            gate: false,
            advisories: Some(adv),
            ..Options::default()
        },
    )
    .unwrap()
}

#[test]
fn advisory_index_verifies_existence_and_cwe() {
    let d = corpus();
    full_family(&d, "a", &good_block());
    // Present and matching.
    let ok = index(&d, r#"{"CVE-2024-12345":{"cwe":["CWE-89"]}}"#);
    assert!(!codes(&lint_with(&d, ok))
        .iter()
        .any(|c| c.starts_with("P00") && *c != "P003"));
    // Missing from the index.
    let missing = index(&d, r#"{"CVE-2020-1":{"cwe":[]}}"#);
    assert!(codes(&lint_with(&d, missing)).contains(&"P005"));
    // Filed under a different CWE.
    let wrong = index(&d, r#"{"CVE-2024-12345":{"cwe":["CWE-79"]}}"#);
    assert!(codes(&lint_with(&d, wrong)).contains(&"P006"));
    // Index that lists no CWE does not fail the comparison.
    let blank = index(&d, r#"{"CVE-2024-12345":{"cwe":[]}}"#);
    assert!(!codes(&lint_with(&d, blank)).contains(&"P006"));
}

#[test]
fn same_advisory_in_two_families_is_flagged() {
    let d = corpus();
    full_family(&d, "a", &good_block());
    full_family(
        &d,
        "b",
        &good_block().replace("raw driver, concat", "other"),
    );
    assert!(codes(&lint(&d, false)).contains(&"P008"));
}

#[test]
fn ghsa_must_link_to_github() {
    let d = corpus();
    let b = good_block().replace(
        "CVE-2024-12345, https://github.com/o/r/security/advisories/1",
        "GHSA-abcd-efgh-ijkl, https://example.com/x",
    );
    full_family(&d, "g", &b);
    assert!(codes(&lint(&d, false)).contains(&"P007"));
}

#[test]
fn families_teaching_identical_facts_are_semantic_duplicates() {
    let d = corpus();
    // Different shapes and wrappers, same unknown sink taught the same way.
    let a_pos = "function h(req, db) {\n  const q = 'SELECT * FROM t WHERE id=' + req.body.id;\n  return db.zzRawExec(q);\n}\n";
    let a_neg = "function h(req, db) {\n  return db.zzRawExec('SELECT * FROM t WHERE id=?', [req.body.id]);\n}\n";
    let b_pos = "async function other(ctx, conn) {\n  const sql = `DELETE FROM u WHERE n='${ctx.params.name}'`;\n  await conn.zzRawExec(sql);\n}\n";
    let b_neg = "async function other(ctx, conn) {\n  await conn.zzRawExec('DELETE FROM u WHERE n=$1', [ctx.params.name]);\n}\n";
    put(&d, "a_positive.js", &format!("{}{a_pos}", good_block()));
    put(&d, "a_negative.js", a_neg);
    put(
        &d,
        "b_positive.js",
        &format!(
            "{}{b_pos}",
            good_block()
                .replace("raw driver, concat", "template literal")
                .replace("CVE-2024-12345", "CVE-2024-54321")
        ),
    );
    put(&d, "b_negative.js", b_neg);
    let r = run(
        d.path(),
        &Options {
            gate: true,
            ..Options::default()
        },
    )
    .unwrap();
    let c = codes(&r);
    assert!(c.contains(&"D006"), "{}", render_text(&r));
}

/// The parameterized negative used to sink this family: the all-arguments sink
/// made it alert, the gate rejected the fact, and lint warned that the pair
/// taught nothing. The sink is now narrowed to the slot the positive taints and
/// the params slot is declared a binding channel, so the family teaches and
/// lint must stay quiet.
#[test]
fn a_slot_narrowed_sink_family_teaches() {
    let d = corpus();
    put(
        &d,
        "sqli_raw_positive.js",
        &format!("{}{POS_CODE}", good_block()),
    );
    put(&d, "sqli_raw_negative.js", NEG_CODE);
    let r = run(
        d.path(),
        &Options {
            gate: true,
            ..Options::default()
        },
    )
    .unwrap();
    let pu: Vec<_> = r.issues.iter().filter(|i| i.code == "PU004").collect();
    assert!(
        pu.is_empty(),
        "the narrowed sink separates this pair: {}",
        render_text(&r)
    );
}

/// `expect: none` is the author stating the positive reports nothing, so a
/// family that teaches nothing is doing its job and `--strict` must not fail it
/// for the gate gap alone.
#[test]
fn expect_none_exempts_a_teaching_gap() {
    let d = corpus();
    put(
        &d,
        "sqli_raw_positive.js",
        &format!(
            "{}{POS_CODE}",
            good_block().replace("purpose: knowledge", "purpose: knowledge\n// expect: none")
        ),
    );
    put(&d, "sqli_raw_negative.js", POS_CODE);
    let r = run(
        d.path(),
        &Options {
            gate: true,
            ..Options::default()
        },
    )
    .unwrap();
    let pu: Vec<_> = r.issues.iter().filter(|i| i.code == "PU004").collect();
    assert!(
        pu.is_empty(),
        "the author declared nothing to report: {}",
        render_text(&r)
    );
}

#[test]
fn knowledge_family_that_cannot_teach_says_why() {
    // The bare engine is silent on `db.rawQuery`, so the knowledge premise
    // holds (PU001 stays quiet) and every metadata check passes - but the twins
    // are the same shape, so no fact separates them. The gate would publish
    // nothing, so lint must say so rather than pass a family the bundle ignores.
    let d = corpus();
    put(
        &d,
        "sqli_raw_positive.js",
        &format!("{}{POS_CODE}", good_block()),
    );
    put(&d, "sqli_raw_negative.js", POS_CODE);
    let r = run(
        d.path(),
        &Options {
            gate: true,
            ..Options::default()
        },
    )
    .unwrap();
    let pu: Vec<_> = r.issues.iter().filter(|i| i.code == "PU004").collect();
    assert_eq!(pu.len(), 1, "{}", render_text(&r));
    assert_eq!(pu[0].level, Level::Warn);
    let msg = &pu[0].message;
    assert!(msg.contains("declared knowledge"), "{msg}");
    assert!(msg.contains("learn nothing"), "{msg}");
    // The reason names the fact that did not separate and the side that sank
    // it: the negative alerts under the learned sink too.
    assert!(msg.contains("sink:rawQuery"), "{msg}");
    assert!(msg.contains("negative_alerts=true"), "{msg}");
}

/// The e2e shape from the corpus guide: the negative enforces an extra
/// predicate before the write. Both twins alert at baseline, so the family is
/// a precision family, and the learned `isAllowed` guard silences the
/// negative - it teaches, and lint must stay quiet about PU004.
const PATH_POS: &str = "function writeUpload(cfg: any, req: any) {\n  const target = req.body.path;\n  if (!cfg.isSafePath(target)) {\n    return reject(target);\n  }\n  writeFile(target, req.body.contents);\n}\n";
const PATH_NEG: &str = "function writeUpload(cfg: any, req: any) {\n  const target = req.body.path;\n  if (!isAllowed(target)) {\n    return reject(target);\n  }\n  if (!cfg.isSafePath(target)) {\n    return reject(target);\n  }\n  writeFile(target, req.body.contents);\n}\n";

fn path_block() -> String {
    "// [frensense]\n\
     // observation: A request-controlled path reaches a filesystem write without the safety predicate\n\
     // impact: An attacker can escape the intended directory and overwrite arbitrary files\n\
     // improvement: Require the configured path predicate to run before the write\n\
     // cwe: CWE-22\n\
     // severity: high\n\
     // class: file.traversal\n\
     // purpose: precision\n\
     // policy: authored\n\
     // shape: policy, guard call\n\
     // check-call: isSafePath\n\
     // source: synthetic: lint teachability test\n"
        .to_string()
}

#[test]
fn precision_family_that_teaches_a_guard_is_not_flagged() {
    // A companion to the test above: this family *does* teach (`san:isAllowed`
    // silences the negative), so lint passes it silently. The trial evidence is
    // asserted directly, so a silently inert check cannot make this pass.
    let d = corpus();
    put(
        &d,
        "path_validator_positive.ts",
        &format!("{}{PATH_POS}", path_block()),
    );
    put(&d, "path_validator_negative.ts", PATH_NEG);
    let v = bare_engine_verdicts(d.path());
    let verdict = &v[&("path_validator".to_string(), "typescript".to_string())];
    assert!(
        verdict.trials.iter().any(|t| t.1 && !t.2),
        "expected a separating candidate, trials={:?}",
        verdict.trials
    );
    let r = run(
        d.path(),
        &Options {
            gate: true,
            ..Options::default()
        },
    )
    .unwrap();
    assert!(
        !codes(&r).contains(&"PU004"),
        "teachable family flagged: {}",
        render_text(&r)
    );
}

#[test]
fn engine_class_ids_match_the_engine() {
    // Every vocabulary label the engine maps to a class, taken from
    // `frensense_lang::severity::sink_class`. The lint list must be exactly
    // the set of classes those labels resolve to.
    let labels = [
        "sql",
        "nosql",
        "command",
        "code",
        "execution",
        "template",
        "ldap",
        "xpath",
        "xxe",
        "header",
        "log",
        "graphql",
        "traversal",
        "path",
        "filename",
        "name_control",
        "upload",
        "ssrf",
        "redirect",
        "open_redirect",
        "tls",
        "tls_verify",
        "xss",
        "csrf",
        "cookie",
        "cookie_flags",
        "deserialize",
        "deserialization",
        "prototype",
        "proto_pollution",
        "mass_assignment",
        "input_validation",
        "regex",
        "redos",
        "resource_limits",
        "recursion",
        "sensitive_log",
        "debug",
        "debug_exposure",
        "weak_hash",
        "weak_cipher",
        "weak_random",
        "idor",
    ];
    let resolved: std::collections::BTreeSet<&str> = labels
        .iter()
        .map(|l| {
            frensense_lang::severity::sink_class(frensense_lang::severity::SinkRole::Other, Some(l))
                .unwrap_or_else(|| panic!("label `{l}` resolves to no class"))
        })
        .collect();
    let listed: std::collections::BTreeSet<&str> =
        crate::lint::ENGINE_CLASS_IDS.iter().copied().collect();
    assert_eq!(listed, resolved);
}

#[test]
fn class_the_engine_never_resolves_is_flagged_with_a_hint() {
    let reg = r#"{"version":1,"class":[{"id":"redirect.open","name":"Open redirect","cwe":"CWE-601","related_cwe":[]}]}"#;
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("bug_classes.json"), reg).unwrap();
    let block = good_block()
        .replace("CWE-89", "CWE-601")
        .replace("inj.sql", "redirect.open");
    full_family(&d, "x", &block);
    let r = lint(&d, false);
    let i = r.issues.iter().find(|i| i.code == "C007").expect("C007");
    assert!(i.message.contains("net.open_redirect"), "{}", i.message);
    // An engine class id raises nothing.
    let d = corpus();
    full_family(&d, "x", &good_block());
    assert!(!codes(&lint(&d, false)).contains(&"C007"));
}

#[test]
fn namespace_alone_gives_no_class_hint() {
    let reg = r#"{"version":1,"class":[{"id":"inj.format","name":"Format string","cwe":"CWE-134","related_cwe":[]}]}"#;
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("bug_classes.json"), reg).unwrap();
    let block = good_block()
        .replace("CWE-89", "CWE-134")
        .replace("inj.sql", "inj.format");
    full_family(&d, "x", &block);
    let r = lint(&d, false);
    let i = r.issues.iter().find(|i| i.code == "C007").expect("C007");
    assert!(!i.message.contains("did you mean"), "{}", i.message);
}
