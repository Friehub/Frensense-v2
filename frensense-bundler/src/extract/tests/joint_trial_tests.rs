// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The battery's `p8_both` shape: the family needs a sink and a sanitizer
//! at once. Alone, the sanitizer cannot separate (the positive is silent
//! until the sink exists), and the sink cannot either (the negative alerts
//! until the sanitizer cuts it). Judged separately both are rejected; the
//! pair is the only trial that can prove either.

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

const POS: &str = concat!(
    "import acme\n",
    "def h(request):\n",
    "    q = request.args.get(\"q\")\n",
    "    return acme.run_it(q)\n",
);
const NEG: &str = concat!(
    "import acme\n",
    "from acme import clean_sql\n",
    "def h(request):\n",
    "    q = request.args.get(\"q\")\n",
    "    return acme.run_it(clean_sql(q))\n",
);

fn family() -> (tempfile::TempDir, Vec<Family>) {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("both_positive.py"),
        "# [frensense]\n# cwe: CWE-89\n# class: inj.sql\n".to_string() + POS,
    )
    .unwrap();
    fs::write(dir.path().join("both_negative.py"), NEG).unwrap();
    let families = group_families(dir.path()).unwrap();
    (dir, families)
}

#[test]
fn a_sink_and_a_sanitizer_that_only_separate_together_are_published_together() {
    let (_dir, families) = family();
    let (config, table) = all_ext_tables();
    let (learned, published) = extract_facts_with_tables(&families, &config, &table);

    let has_sink = published.iter().any(|f| {
        matches!(&f.entry,
            LearnedFactEntry::Sink { call, .. }
            | LearnedFactEntry::LanguageSinkSlots { call, .. } if call == "run_it")
    });
    let has_sanitizer = published.iter().any(|f| {
        matches!(&f.entry,
            LearnedFactEntry::Sanitizer { call, .. }
            | LearnedFactEntry::LanguageSanitizer { call, .. } if call == "clean_sql")
    });
    assert!(
        has_sink && has_sanitizer,
        "both facts need the other to separate: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );

    // Held-out behaviour: the published pair separates the twins it was
    // learned from, which neither fact alone would have.
    let mut scanned = table.clone();
    scanned.merge(&learned);
    let pos = vec![("pos.py".to_string(), POS.to_string(), "py".to_string())];
    let neg = vec![("neg.py".to_string(), NEG.to_string(), "py".to_string())];
    assert!(
        alerts(&scan_variant(&pos, &config, &scanned)),
        "the positive must still alert"
    );
    assert!(
        !alerts(&scan_variant(&neg, &config, &scanned)),
        "the negative's sanitizer must now cut the sink"
    );
}
