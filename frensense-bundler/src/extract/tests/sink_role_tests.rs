// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! A learned sink is installed neutral, and pack sanitizers are role-gated.
//! Without the family's class the negative never goes quiet, so the gate
//! rejects the sink and the family teaches nothing.

use super::prelude::*;

fn all_ext_tables() -> (TaintConfig, FactTable) {
    let all_extensions: Vec<&str> = frensense_lang::all_specs()
        .flat_map(|s| s.extensions().iter().copied())
        .collect();
    tables_from_exts_with_pack(
        all_extensions,
        crate::format::default_pack().learned_facts.as_slice(),
    )
}

/// The battery's `p7_readany` shape: a new sink, and a negative whose
/// safety is `secure_filename`, which the pack already knows.
fn readany_family() -> (tempfile::TempDir, Vec<Family>) {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("readany_positive.py"),
        concat!(
            "# [frensense]\n",
            "# cwe: CWE-22\n",
            "# class: path.traversal\n",
            "def handle(request):\n",
            "    name = request.args.get('n')\n",
            "    return acme_files.read_any(name)\n",
        ),
    )
    .unwrap();
    fs::write(
        dir.path().join("readany_negative.py"),
        concat!(
            "from werkzeug.utils import secure_filename\n",
            "def handle(request):\n",
            "    name = request.args.get('n')\n",
            "    return acme_files.read_any(secure_filename(name))\n",
        ),
    )
    .unwrap();
    let families = group_families(dir.path()).unwrap();
    (dir, families)
}

fn taught_sink(published: &[LearnedFact], call: &str) -> bool {
    published.iter().any(|f| {
        matches!(&f.entry, LearnedFactEntry::Sink { call: c, .. } if c == call)
            || matches!(&f.entry, LearnedFactEntry::LanguageSinkSlots { call: c, .. } if c == call)
    })
}

#[test]
fn the_class_lets_a_pack_sanitizer_cut_the_negative() {
    let (_dir, families) = readany_family();
    let (config, table) = all_ext_tables();
    let (_learned, published) = extract_facts_with_tables(&families, &config, &table);
    assert!(
        taught_sink(&published, "read_any"),
        "body: the traversal role lets `secure_filename` cut the negative, so the sink must \
         publish: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );
}

/// The role is what makes the difference: with the sink installed as
/// `Other` the same pair separates nothing.
#[test]
fn an_unclassified_sink_is_cut_by_no_pack_sanitizer() {
    let (_dir, families) = readany_family();
    let (config, table) = all_ext_tables();
    let prep = gate::PreparedFamily::new(&families[0], &table).unwrap();
    let mut neutral = table.clone();
    apply_candidate(
        &mut neutral,
        &Candidate::Sink {
            call: "read_any".into(),
            package: None,
            dangerous: Default::default(),
            role: "other".into(),
            label: None,
            binding_args_safe: false,
        },
    );
    assert!(
        !prep.separates(&config, &neutral),
        "a role-less sink must leave the negative alerting - that is the bug the class fixes"
    );
}
