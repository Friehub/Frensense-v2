// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! A learned fact is about a call shape in shared syntax, so the fixture's
//! extension must not decide which files the bundle covers. A `.js` family
//! taught a JavaScript-keyed fact that never armed on `.ts`; the same corpus
//! copied to `.ts` did the reverse.

use super::prelude::*;

use crate::format::load_bundle;

const POS: &str = concat!(
    "function h(req, db) {\n",
    "  const q = 'SELECT * FROM t WHERE id=' + req.body.id;\n",
    "  return db.rawQuery(q);\n",
    "}\n",
);
const NEG: &str = concat!(
    "function h(req, db) {\n",
    "  return db.rawQuery('SELECT 1');\n",
    "}\n",
);

fn built(ext: &str) -> crate::format::LoadedBundle {
    let dir = TempDir::new().unwrap();
    // The family's `cwe:` is what classifies the learned sink, exactly as
    // the published bundle does for its consumers.
    fs::write(
        dir.path().join(format!("raw_positive.{ext}")),
        "// [frensense]\n// cwe: CWE-89\n// class: inj.sql\n".to_string() + POS,
    )
    .unwrap();
    fs::write(dir.path().join(format!("raw_negative.{ext}")), NEG).unwrap();
    let (bytes, _) = crate::builder::build_facts_bundle(dir.path()).unwrap();
    load_bundle(&bytes).expect("bundle loads")
}

/// Every language key the bundle carries for `call`.
fn languages_for(loaded: &crate::format::LoadedBundle, call: &str) -> Vec<String> {
    loaded
        .learned_facts
        .iter()
        .filter_map(|e| match e {
            LearnedFactEntry::LanguageSinkSlots {
                language, call: c, ..
            } if c == call => Some(language.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_js_taught_fact_also_ships_the_ts_key() {
    let loaded = built("js");
    let langs = languages_for(&loaded, "rawQuery");
    assert!(
        langs.iter().any(|l| l == "javascript"),
        "the JS key must be there: {langs:?} in {:?}",
        loaded.learned_facts
    );
    assert!(
        langs.iter().any(|l| l == "typescript"),
        "a .ts scan filters on `typescript`, so the js-taught fact must ship that key: {langs:?}"
    );
}

#[test]
fn a_taught_sink_ships_the_role_its_family_declared() {
    let loaded = built("ts");
    let role = loaded
        .sink_roles
        .iter()
        .find(|r| r.call == "rawQuery")
        .expect("role table entry for the taught sink");
    assert_eq!(role.role, "execution");
    assert_eq!(role.label.as_deref(), Some("sql"));
}

#[test]
fn a_ts_taught_fact_also_ships_the_js_key() {
    let loaded = built("ts");
    let langs = languages_for(&loaded, "rawQuery");
    assert!(
        langs.iter().any(|l| l == "typescript"),
        "the TS key must be there: {langs:?}"
    );
    assert!(
        langs.iter().any(|l| l == "javascript"),
        "a .js scan filters on `javascript`, so the ts-taught fact must ship that key: {langs:?}"
    );
}
