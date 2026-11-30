// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The battery's `p2_runquery` shape: an all-arguments sink makes the
//! negative (which passes tainted data only as a bound parameter) alert, so
//! the gate rejects it and the family teaches nothing. The positive's taint
//! says which slot is dangerous; the negative says which one is a channel.

use super::prelude::*;

use std::collections::BTreeSet;

fn all_ext_tables() -> (TaintConfig, FactTable) {
    let all_extensions: Vec<&str> = frensense_lang::all_specs()
        .flat_map(|s| s.extensions().iter().copied())
        .collect();
    tables_from_exts_with_pack(
        all_extensions,
        crate::format::default_pack().learned_facts.as_slice(),
    )
}

const POS: &str = concat!(
    "function h(req, db) {\n",
    "  const q = 'SELECT * FROM t WHERE id=' + req.body.id;\n",
    "  return db.run_query(q, []);\n",
    "}\n",
);
// Tainted data in the bound-parameter slot only, which the all-arguments
// reading treats as a second injection point.
const NEG: &str = concat!(
    "function h(req, db) {\n",
    "  return db.run_query('SELECT * FROM t WHERE id = ?', req.body.id);\n",
    "}\n",
);

fn family() -> (tempfile::TempDir, Vec<Family>) {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("runquery_positive.js"),
        "// [frensense]\n// cwe: CWE-89\n// class: inj.sql\n".to_string() + POS,
    )
    .unwrap();
    fs::write(dir.path().join("runquery_negative.js"), NEG).unwrap();
    let families = group_families(dir.path()).unwrap();
    (dir, families)
}

fn published_sink(published: &[LearnedFact]) -> (BTreeSet<usize>, bool) {
    published
        .iter()
        .find_map(|f| match &f.entry {
            LearnedFactEntry::LanguageSinkSlots {
                call,
                dangerous_args,
                binding_args_safe,
                ..
            } if call == "run_query" => Some((dangerous_args.clone(), *binding_args_safe)),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "the sink must publish: {:?}",
                published.iter().map(|f| &f.entry).collect::<Vec<_>>()
            )
        })
}

#[test]
fn the_positive_narrows_the_slot_and_the_negative_names_the_channel() {
    let (_dir, families) = family();
    let (config, table) = all_ext_tables();
    let (_learned, published) = extract_facts_with_tables(&families, &config, &table);
    let (dangerous, binding) = published_sink(&published);
    assert_eq!(
        dangerous,
        [0].into_iter().collect::<BTreeSet<usize>>(),
        "only the query-string slot carries the positive's taint"
    );
    assert!(
        binding,
        "the negative passed tainted data through the params slot, so that slot is a \
         binding channel rather than an injection point"
    );
}

/// Held-out behaviour: the published fact is quiet when only the bound
/// parameter is tainted, and alerts when the query string is.
#[test]
fn the_published_fact_tells_the_two_channels_apart() {
    let (_dir, families) = family();
    let (config, table) = all_ext_tables();
    let (learned, published) = extract_facts_with_tables(&families, &config, &table);
    let _ = published;

    let mut scanned = table.clone();
    scanned.merge(&learned);
    let quiet = vec![("held.ts".to_string(), NEG.to_string(), "ts".to_string())];
    assert!(
        !alerts(&scan_variant(&quiet, &config, &scanned)),
        "tainted params only must stay quiet"
    );
    let vulnerable = vec![("held.ts".to_string(), POS.to_string(), "ts".to_string())];
    assert!(
        alerts(&scan_variant(&vulnerable, &config, &scanned)),
        "a tainted query string must alert"
    );
}
