// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Family grouping pins: multi-language stem collisions must split into
//! per-language sub-families (learned facts are language-blind - call
//! matching is by last segment), while clean single-language corpora
//! keep their bare family ids.

use super::prelude::*;

fn write(dir: &TempDir, rel: &str, body: &str) {
    let p = dir.path().join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

#[test]
fn same_stem_different_languages_splits_into_sub_families() {
    let dir = TempDir::new().unwrap();
    write(&dir, "foo_positive.py", "def h(req):\n    return req\n");
    write(&dir, "foo_negative.py", "def h():\n    return 1\n");
    write(
        &dir,
        "foo_positive.ts",
        "export function h(req: any) { return req; }\n",
    );
    write(
        &dir,
        "foo_negative.ts",
        "export function h() { return 1; }\n",
    );

    let families = group_families(dir.path()).unwrap();
    let ids: Vec<&str> = families.iter().map(|f| f.id.as_str()).collect();
    // The bare id must NOT exist anymore: votes would cross languages.
    assert!(!ids.contains(&"foo"), "ids: {ids:?}");
    assert!(ids.contains(&"foo (python)"), "ids: {ids:?}");
    assert!(ids.contains(&"foo (typescript)"), "ids: {ids:?}");
    for f in &families {
        assert_eq!(f.positives.len(), 1, "{}", f.id);
        assert_eq!(f.negatives.len(), 1, "{}", f.id);
        // Each sub-family is single-language.
        let lang = f.positives[0].2.as_str();
        assert!(
            f.negatives.iter().all(|(_, _, e)| e == lang),
            "family {} mixed languages",
            f.id
        );
    }
}

#[test]
fn ts_and_tsx_stay_one_family() {
    // Both extensions resolve to the same language spec (typescript).
    let dir = TempDir::new().unwrap();
    write(
        &dir,
        "bar_positive.ts",
        "export function h(req: any) { return req; }\n",
    );
    write(
        &dir,
        "bar_negative.tsx",
        "export function h() { return 1; }\n",
    );

    let families = group_families(dir.path()).unwrap();
    assert_eq!(families.len(), 1);
    assert_eq!(families[0].id, "bar");
    assert_eq!(families[0].positives.len(), 1);
    assert_eq!(families[0].negatives.len(), 1);
}

#[test]
fn clean_single_language_corpus_keeps_bare_ids() {
    let dir = TempDir::new().unwrap();
    write(&dir, "sql_positive.py", "def h(req):\n    return req\n");
    write(&dir, "sql_negative.py", "def h():\n    return 1\n");
    write(
        &dir,
        "xss_positive.ts",
        "export function h(req: any) { return req; }\n",
    );
    write(
        &dir,
        "xss_negative.ts",
        "export function h() { return 1; }\n",
    );

    let families = group_families(dir.path()).unwrap();
    let ids: Vec<&str> = families.iter().map(|f| f.id.as_str()).collect();
    assert!(ids.contains(&"sql"), "ids: {ids:?}");
    assert!(ids.contains(&"xss"), "ids: {ids:?}");
    assert_eq!(families.len(), 2);
}

#[test]
fn heldout_variants_are_excluded_from_grouping() {
    // Held-out files are blind-verification material: they must never
    // contribute a family, facts, or votes to the extracted bundle.
    let dir = TempDir::new().unwrap();
    write(
        &dir,
        "uaf_positive.c",
        "void h(void) { char *p; free(p); }\n",
    );
    write(
        &dir,
        "uaf_negative.c",
        "void h(void) { char *p = 0; free(p); }\n",
    );
    write(
        &dir,
        "uaf_heldout_positive.c",
        "void g(void) { char *q; free(q); }\n",
    );
    write(
        &dir,
        "uaf_heldout_negative.c",
        "void g(void) { char *q = 0; free(q); }\n",
    );

    let families = group_families(dir.path()).unwrap();
    let ids: Vec<&str> = families.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, vec!["uaf"], "ids: {ids:?}");
    assert_eq!(
        families[0].positives.len(),
        1,
        "held-out leaked into positives"
    );
    assert_eq!(
        families[0].negatives.len(),
        1,
        "held-out leaked into negatives"
    );
}

#[test]
fn declared_check_call_survives_language_split() {
    // The metadata comment is language-specific syntax; the py variant
    // declares it and only the python sub-family carries it.
    let dir = TempDir::new().unwrap();
    write(
        &dir,
        "adm_positive.py",
        "# [frensense]\n# check-call: admin_reset\ndef h():\n    admin_reset()\n",
    );
    write(&dir, "adm_negative.py", "def h():\n    return 1\n");
    write(
        &dir,
        "adm_positive.ts",
        "export function h() { adminReset(); }\n",
    );
    write(
        &dir,
        "adm_negative.ts",
        "export function h() { return 1; }\n",
    );

    let families = group_families(dir.path()).unwrap();
    let py = families.iter().find(|f| f.id == "adm (python)").unwrap();
    let ts = families
        .iter()
        .find(|f| f.id == "adm (typescript)")
        .unwrap();
    assert_eq!(py.declared_check_call.as_deref(), Some("admin_reset"));
    assert_eq!(ts.declared_check_call, None);
}

#[test]
fn check_call_outside_metadata_block_is_ignored() {
    let dir = TempDir::new().unwrap();
    write(
        &dir,
        "reset_positive.py",
        "# check-call: admin_reset\ndef h():\n    admin_reset()\n",
    );
    write(&dir, "reset_negative.py", "def h():\n    return 1\n");

    let families = group_families(dir.path()).unwrap();
    assert_eq!(families.len(), 1);
    assert_eq!(families[0].declared_check_call, None);
}

#[test]
fn partial_collision_only_splits_the_colliding_stem() {
    // `baz` mixes py+ts; sibling stem `qux` is py-only and must keep its
    // bare id and its files untouched.
    let dir = TempDir::new().unwrap();
    write(&dir, "baz_positive.py", "def h(req):\n    return req\n");
    write(
        &dir,
        "baz_negative.ts",
        "export function h() { return 1; }\n",
    );
    write(&dir, "qux_positive.py", "def h(req):\n    return req\n");
    write(&dir, "qux_negative.py", "def h():\n    return 1\n");

    let families = group_families(dir.path()).unwrap();
    let ids: Vec<&str> = families.iter().map(|f| f.id.as_str()).collect();
    assert!(ids.contains(&"baz (python)"), "ids: {ids:?}");
    assert!(ids.contains(&"baz (typescript)"), "ids: {ids:?}");
    assert!(ids.contains(&"qux"), "ids: {ids:?}");
    let qux = families.iter().find(|f| f.id == "qux").unwrap();
    assert_eq!(qux.positives.len(), 1);
    assert_eq!(qux.negatives.len(), 1);
}
