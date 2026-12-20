// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Replay-gate certification of IDOR (absence/guard) corpus families.
//!
//! The three clauses the gate needs for an absence rule are exercised here:
//! 1. a load-bearing voter (not one that already separated at baseline),
//! 2. an attributable twin delta (the negative is the positive plus a guard),
//! 3. guard necessity (clearing the principal vocabulary makes the negative
//!    alert), plus the positive path where a custom finder is taught and the
//!    published bundle separates its twins.

use super::prelude::*;

fn tables_for(ext: &str) -> (TaintConfig, FactTable) {
    tables_from_exts_with_pack(
        [ext],
        crate::format::default_pack().learned_facts.as_slice(),
    )
}

fn run_family(
    stem: &str,
    ext: &str,
    pos: &str,
    neg: &str,
) -> (Vec<LearnedFact>, FactTable, TaintConfig, FactTable) {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join(format!("{stem}_positive.{ext}")),
        pos.to_string(),
    )
    .unwrap();
    fs::write(
        dir.path().join(format!("{stem}_negative.{ext}")),
        neg.to_string(),
    )
    .unwrap();
    let families = group_families(dir.path()).unwrap();
    let (config, table) = tables_for(ext);
    let (learned, published) = extract_facts_with_tables(&families, &config, &table);
    (published, learned, config, table)
}

fn scanned_with(learned: &FactTable, table: &FactTable) -> FactTable {
    let mut scanned = table.clone();
    scanned.merge(learned);
    scanned
}

fn has_idor_finder(published: &[LearnedFact], call: &str, keys: &[&str]) -> bool {
    published.iter().any(|f| match &f.entry {
        LearnedFactEntry::LanguageIdorSink {
            call: c, keys: k, ..
        }
        | LearnedFactEntry::IdorFinderSink { call: c, keys: k } => {
            c.rsplit('.').next() == call.rsplit('.').next()
                && k == &keys.iter().map(|s| s.to_string()).collect::<Vec<_>>()
        }
        _ => false,
    })
}

const JS_POS: &str = r#"// [frensense]
// cwe: CWE-639
// class: authz.idor
export function handler(req: any, db: any) {
  return db.findUserRecord({ account: req.params.account });
}
"#;
const JS_NEG: &str = r#"export function handler(req: any, db: any) {
  return db.findUserRecord({ account: req.user.account });
}
"#;

#[test]
fn js_custom_finder_is_published_and_separates_its_twins() {
    let (published, learned, config, table) = run_family("js_idor", "ts", JS_POS, JS_NEG);
    assert!(
        published.iter().any(|f| matches!(
            &f.entry,
            LearnedFactEntry::LanguageIdorSink { language, call, keys }
                if language == "typescript"
                    && call == "db.findUserRecord"
                    && keys == &["account".to_string()]
        )),
        "JS IDOR finder must publish language-scoped with request-only keys: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );

    let scanned = scanned_with(&learned, &table);
    let pos = vec![("p.ts".to_string(), JS_POS.to_string(), "ts".to_string())];
    let neg = vec![("n.ts".to_string(), JS_NEG.to_string(), "ts".to_string())];
    assert!(
        alerts(&scan_variant(&pos, &config, &scanned)),
        "the positive must alert under the published bundle"
    );
    assert!(
        !alerts(&scan_variant(&neg, &config, &scanned)),
        "the guarded negative must stay silent under the published bundle"
    );
}

#[test]
fn python_dict_and_kwarg_finders_publish_language_scoped() {
    let obj_pos = r#"# [frensense]
# cwe: CWE-639
# class: authz.idor
def handler(request, db):
    return db.find_by_account({"account": request.client.account})
"#;
    let obj_neg = r#"def handler(request, db):
    return db.find_by_account({"account": request.user.account})
"#;
    let (published, learned, config, table) = run_family("py_idor_obj", "py", obj_pos, obj_neg);
    assert!(
        has_idor_finder(&published, "db.find_by_account", &["account"]),
        "python dict finder must publish: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );
    let scanned = scanned_with(&learned, &table);
    let pos = vec![("p.py".to_string(), obj_pos.to_string(), "py".to_string())];
    let neg = vec![("n.py".to_string(), obj_neg.to_string(), "py".to_string())];
    assert!(alerts(&scan_variant(&pos, &config, &scanned)));
    assert!(!alerts(&scan_variant(&neg, &config, &scanned)));

    let kw_pos = r#"# [frensense]
# cwe: CWE-639
# class: authz.idor
def handler(request, db):
    return db.find_by_account(account=request.client.account)
"#;
    let kw_neg = r#"def handler(request, db):
    return db.find_by_account(account=request.user.account)
"#;
    let (published, learned, config, table) = run_family("py_idor_kw", "py", kw_pos, kw_neg);
    assert!(
        published.iter().any(|f| matches!(
            &f.entry,
            LearnedFactEntry::LanguageIdorSink { language, call, keys }
                if language == "python"
                    && call == "db.find_by_account"
                    && keys == &["account".to_string()]
        )),
        "python keyword finder must publish: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );
    let scanned = scanned_with(&learned, &table);
    let pos = vec![("p.py".to_string(), kw_pos.to_string(), "py".to_string())];
    let neg = vec![("n.py".to_string(), kw_neg.to_string(), "py".to_string())];
    assert!(alerts(&scan_variant(&pos, &config, &scanned)));
    assert!(!alerts(&scan_variant(&neg, &config, &scanned)));
}

#[test]
fn non_attributable_twin_does_not_publish_idor_finder() {
    let neg = r#"export function handler(req: any, db: any) {
  return db.findUserRecord({ account: currentAccount() });
}
"#;
    let (published, _, _, _) = run_family("js_bad_shape", "ts", JS_POS, neg);
    assert!(
        !published.iter().any(|f| matches!(
            &f.entry,
            LearnedFactEntry::IdorFinderSink { .. } | LearnedFactEntry::LanguageIdorSink { .. }
        )),
        "a rewritten negative must not certify an IDOR finder: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );
}

#[test]
fn guard_against_a_constant_is_not_a_principal_proof() {
    let pos = r#"// [frensense]
// cwe: CWE-639
// class: authz.idor
export function handler(req: any, db: any) {
  const rec = db.findUserRecord({ account: req.params.account });
  return rec;
}
"#;
    let neg = r#"export function handler(req: any, db: any) {
  const rec = db.findUserRecord({ account: req.params.account });
  if (rec.ownerId !== "admin") return null;
  return rec;
}
"#;
    let (published, _, _, _) = run_family("js_const_guard", "ts", pos, neg);
    assert!(
        !published.iter().any(|f| matches!(
            &f.entry,
            LearnedFactEntry::IdorFinderSink { .. } | LearnedFactEntry::LanguageIdorSink { .. }
        )),
        "a guard comparing the owner to a constant is not a principal proof: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );
}

#[test]
fn passenger_voter_does_not_certify_a_second_finder() {
    let pos = r#"// [frensense]
// cwe: CWE-639
// class: authz.idor
export function handler(req: any, db: any) {
  db.findOne({ _id: req.params.id });
  return db.findUserRecord({ account: req.params.account });
}
"#;
    let (published, _, _, _) = run_family("js_passenger", "ts", pos, JS_NEG);
    assert!(
        !published.iter().any(|f| matches!(
            &f.entry,
            LearnedFactEntry::IdorFinderSink { .. } | LearnedFactEntry::LanguageIdorSink { .. }
        )),
        "a voter that already separated at baseline is a passenger: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );
}

#[test]
fn proposal_reads_identity_keys_from_the_positive_twin() {
    let pos = r#"# [frensense]
# cwe: CWE-639
# class: authz.idor
def handler(request, db):
    return db.find_by_account({"account": request.client.account})
"#;
    let neg = r#"def handler(request, db):
    return db.find_by_account({"account": request.user.account, "owner_id": request.user.id})
"#;
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("p_positive.py"), pos).unwrap();
    fs::write(dir.path().join("p_negative.py"), neg).unwrap();
    let families = group_families(dir.path()).unwrap();
    let (config, table) = tables_for("py");
    let candidates = crate::extract::propose(&families[0], &config, &table);
    assert!(
        candidates.iter().any(|c| matches!(
            c,
            Candidate::IdorFinderSink { call, keys }
                if call == "db.find_by_account" && keys == &["account".to_string()]
        )),
        "expected IdorFinderSink keyed by account, got {candidates:?}"
    );
}
