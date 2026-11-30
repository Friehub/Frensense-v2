// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The battery's `p5_custom_source` shape: the sink and the flow shape are
//! already modelled, but the value's *origin* is not, so the positive stays
//! silent and no sink candidate can explain it. A source fact is the only
//! shape that can, and the gate still has to prove it.

use super::prelude::*;

pub(super) fn all_ext_tables() -> (TaintConfig, FactTable) {
    let all_extensions: Vec<&str> = frensense_lang::all_specs()
        .flat_map(|s| s.extensions().iter().copied())
        .collect();
    tables_from_exts_with_pack(
        all_extensions,
        crate::format::default_pack().learned_facts.as_slice(),
    )
}

const POS: &str = concat!(
    "import acme_web\n",
    "import os\n",
    "def h(request):\n",
    "    c = acme_web.query_param(\"c\")\n",
    "    return os.system(\"echo \" + c)\n",
);
const NEG: &str = concat!(
    "import os\n",
    "def h(request):\n",
    "    return os.system(\"echo safe\")\n",
);

fn write_family(dir: &TempDir, extra: &str) {
    fs::write(
        dir.path().join("src_positive.py"),
        "# [frensense]\n# cwe: CWE-78\n".to_string() + extra + POS,
    )
    .unwrap();
    fs::write(dir.path().join("src_negative.py"), NEG).unwrap();
}

fn published_source(published: &[LearnedFact]) -> Option<String> {
    published.iter().find_map(|f| match &f.entry {
        LearnedFactEntry::Source { pattern, .. }
        | LearnedFactEntry::LanguageSource { pattern, .. } => Some(pattern.clone()),
        _ => None,
    })
}

#[test]
fn a_silent_positive_teaches_the_call_that_produced_the_taint() {
    let dir = TempDir::new().unwrap();
    write_family(&dir, "");
    let families = group_families(dir.path()).unwrap();
    let (config, table) = all_ext_tables();
    let (learned, published) = extract_facts_with_tables(&families, &config, &table);

    assert_eq!(
        published_source(&published).as_deref(),
        Some("acme_web.query_param"),
        "the producer of the value the known sink consumes is the source: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );

    // Held-out: a second call site of the same source flags.
    let mut scanned = table.clone();
    scanned.merge(&learned);
    let heldout = vec![(
        "heldout.py".to_string(),
        "import acme_web\nimport os\ndef g():\n    os.system(acme_web.query_param('c'))\n"
            .to_string(),
        "py".to_string(),
    )];
    assert!(
        alerts(&scan_variant(&heldout, &config, &scanned)),
        "a held-out call site of the learned source must flag"
    );
}

#[test]
fn a_declared_source_goes_through_the_gate_and_ships() {
    let dir = TempDir::new().unwrap();
    write_family(&dir, "");
    fs::write(
        dir.path().join("facts.txt"),
        "source family=src call=acme_web.query_param package=acme_web url=https://docs/acme-web\n",
    )
    .unwrap();
    let (bytes, published) = crate::builder::build_facts_bundle(dir.path()).unwrap();
    assert_eq!(
        published_source(&published).as_deref(),
        Some("acme_web.query_param")
    );
    let loaded = crate::format::load_bundle(&bytes).unwrap();
    assert!(
        loaded.learned_facts.iter().any(|e| matches!(
            e,
            LearnedFactEntry::LanguageSource { pattern, package: Some(pkg), .. }
                if pattern == "acme_web.query_param" && pkg == "acme_web"
        )),
        "the declaration must survive serialization with its package: {:?}",
        loaded.learned_facts
    );
}

#[test]
fn a_declared_origin_scopes_a_receiver_the_import_table_cannot_name() {
    let dir = TempDir::new().unwrap();
    // The receiver is `getConn()`'s result: no import names `connect`'s
    // package at the call site, so the family states the origin.
    fs::write(
        dir.path().join("conn_positive.js"),
        "// [frensense]\n// cwe: CWE-89\n// class: inj.sql\n// origin: acme-db2\n\
         import acme_db2 from 'acme-db2';\n\
         function getConn() { return acme_db2.connect(); }\n\
         function h(req) {\n  const t = req.query.q;\n  return getConn().execute_raw(t);\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("conn_negative.js"),
        "import acme_db2 from 'acme-db2';\n\
         function getConn() { return acme_db2.connect(); }\n\
         function h() { return getConn().execute_raw('SELECT 1'); }\n",
    )
    .unwrap();
    let families = group_families(dir.path()).unwrap();
    let (config, table) = all_ext_tables();
    let (_learned, published) = extract_facts_with_tables(&families, &config, &table);
    let package = published
        .iter()
        .find_map(|f| match &f.entry {
            LearnedFactEntry::LanguageSinkSlots { call, package, .. } if call == "execute_raw" => {
                Some(package.clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "the helper-return sink must publish: {:?}",
                published.iter().map(|f| &f.entry).collect::<Vec<_>>()
            )
        });
    assert_eq!(
        package.as_deref(),
        Some("acme-db2"),
        "a declared origin must scope the fact instead of shipping it unscoped"
    );
}

#[test]
fn a_declared_source_nothing_proves_publishes_nothing() {
    let dir = TempDir::new().unwrap();
    write_family(&dir, "");
    fs::write(
        dir.path().join("facts.txt"),
        "source family=src call=acme_web.never_called package=acme_web\n",
    )
    .unwrap();
    let (_bytes, published) = crate::builder::build_facts_bundle(dir.path()).unwrap();
    assert!(
        !published.iter().any(|f| matches!(
            &f.entry,
            LearnedFactEntry::Source { pattern, .. }
                | LearnedFactEntry::LanguageSource { pattern, .. }
                if pattern == "acme_web.never_called"
        )),
        "a declaration the corpus does not support must not publish: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );
}
