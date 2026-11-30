// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use std::fs;
use tempfile::TempDir;

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::engine::BackwardVerdict;
use frensense_engine::analysis::taint::facts::{
    tables_from_exts_with_pack, FactTable, LearnedFactEntry, PolicyFact, PolicyRequirement,
    PolicyScope,
};
use frensense_engine::scan;

use super::*;

mod build_contract_tests {
    //! The build's own contract checks: a declared class must exist in the
    //! registry (the sink role and the report card are keyed by it), so a typo
    //! fails the build instead of shipping facts nothing can classify.

    use super::*;

    fn registry(dir: &TempDir, classes: &str) {
        fs::write(
            dir.path().join("bug_classes.json"),
            format!("{{\"class\":[{classes}]}}"),
        )
        .unwrap();
    }

    const KNOWN: &str = r#"{"id":"inj.sql","name":"SQL injection","cwe":"CWE-89"}"#;

    fn pair(dir: &TempDir, block: &str) {
        fs::write(
            dir.path().join("q_positive.js"),
            format!(
                "{block}function h(req, db) {{\n  const q = 'SELECT 1 WHERE a=' + req.query.a;\n  return db.runQuery(q);\n}}\n"
            ),
        )
        .unwrap();
        fs::write(
            dir.path().join("q_negative.js"),
            "function h(req, db) {\n  return db.runQuery('SELECT 1 WHERE a=?', [req.query.a]);\n}\n",
        )
        .unwrap();
    }

    #[test]
    fn an_unknown_declared_class_fails_the_build() {
        let dir = TempDir::new().unwrap();
        registry(&dir, KNOWN);
        pair(&dir, "// [frensense]\n// class: inj.nope\n");
        let err = crate::builder::build_facts_bundle(dir.path()).unwrap_err();
        assert!(
            err.contains("unknown bug class") && err.contains("inj.nope"),
            "{err}"
        );
    }

    #[test]
    fn a_declared_class_from_the_registry_builds() {
        let dir = TempDir::new().unwrap();
        registry(&dir, KNOWN);
        pair(&dir, "// [frensense]\n// class: inj.sql\n");
        assert!(crate::builder::build_facts_bundle(dir.path()).is_ok());
    }

    #[test]
    fn a_corpus_without_a_registry_still_builds() {
        let dir = TempDir::new().unwrap();
        pair(&dir, "// [frensense]\n// cwe: CWE-89\n");
        assert!(crate::builder::build_facts_bundle(dir.path()).is_ok());
    }
}

mod metadata_tests {
    //! `[frensense]` advisory metadata: parsing from positive comment
    //! blocks (both comment syntaxes) and baking into the `.frc` payload as
    //! `BundlePattern` entries.

    use super::*;

    const TS_BLOCK: &str = r#"// [frensense]
// observation: User data reaches the sink unescaped.
// impact: Stored XSS against every viewer of the record.
// improvement: Escape on render with the framework's auto-escaping.
// cwe: CWE-79
// class: inj.sql
// cvss: 7.4
// owasp: A03:2021
// severity: High

export function handle(req: any, api: any) {
  const q = 'q=' + req.query.q;
  return api.runQuery(q);
}
"#;

    #[test]
    fn parse_full_block_all_fields() {
        let meta = FamilyMetadata::parse(TS_BLOCK, "ts", 30);
        assert_eq!(
            meta.observation.as_deref(),
            Some("User data reaches the sink unescaped.")
        );
        assert_eq!(
            meta.impact.as_deref(),
            Some("Stored XSS against every viewer of the record.")
        );
        assert_eq!(
            meta.improvement.as_deref(),
            Some("Escape on render with the framework's auto-escaping.")
        );
        assert_eq!(meta.cwe.as_deref(), Some("CWE-79"));
        assert_eq!(meta.cvss, Some(7.4));
        assert_eq!(meta.owasp.as_deref(), Some("A03:2021"));
        assert_eq!(meta.severity.as_deref(), Some("High"));
    }

    #[test]
    fn parse_python_hash_comments() {
        let src = "# [frensense]\n# observation: Exec runs user input.\n# severity: Critical\n\ndef h():\n    pass\n";
        let meta = FamilyMetadata::parse(src, "py", 30);
        assert_eq!(meta.observation.as_deref(), Some("Exec runs user input."));
        assert_eq!(meta.severity.as_deref(), Some("Critical"));
        assert_eq!(meta.impact, None);
    }

    #[test]
    fn no_block_yields_default() {
        let meta = FamilyMetadata::parse("export function h() {}\n", "ts", 30);
        assert_eq!(meta, FamilyMetadata::default());
    }

    #[test]
    fn block_must_open_with_marker() {
        // Comment lines WITHOUT the [frensense] opener must not be parsed.
        let src = "// observation: not in a block\nexport function h() {}\n";
        assert_eq!(
            FamilyMetadata::parse(src, "ts", 30),
            FamilyMetadata::default()
        );
    }

    #[test]
    fn non_comment_line_closes_block() {
        // The block ends at the first non-comment line; a later `key: value`
        // in a second comment run must not leak into the first block.
        let src = "// [frensense]\n// severity: High\n\nexport function h() {}\n// severity: Low\n";
        let meta = FamilyMetadata::parse(src, "ts", 30);
        assert_eq!(meta.severity.as_deref(), Some("High"));
    }

    #[test]
    fn metadata_survives_bundle_roundtrip() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("adv_positive.ts"), TS_BLOCK).unwrap();
        fs::write(
            dir.path().join("adv_negative.ts"),
            "export function handle(req: any, api: any) {\n  return api.runQuery('q=?', [req.query.q]);\n}\n",
        )
        .unwrap();

        let families = group_families(dir.path()).unwrap();
        assert_eq!(families[0].id, "adv");
        assert_eq!(families[0].metadata.cwe.as_deref(), Some("CWE-79"));

        let (bytes, _) = crate::builder::build_facts_bundle(dir.path()).unwrap();
        let loaded = crate::format::load_bundle(&bytes).unwrap();
        let pat = loaded
            .patterns
            .iter()
            .find(|p| p.id == "adv")
            .expect("family pattern in bundle");
        assert_eq!(
            pat.observation.as_deref(),
            Some("User data reaches the sink unescaped.")
        );
        assert_eq!(pat.cwe.as_deref(), Some("CWE-79"));
        assert_eq!(pat.cvss, Some(7.4));
        assert_eq!(pat.severity.as_deref(), Some("High"));
    }

    /// A family the gate learned nothing from ships no pattern: a pattern is
    /// the advisory join for the findings its `rules` cause, and this family
    /// causes none.
    #[test]
    fn family_that_teaches_nothing_ships_no_pattern() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("bare_positive.ts"),
            "export function h(req: any) { return req; }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("bare_negative.ts"),
            "export function h() { return 1; }\n",
        )
        .unwrap();

        let (bytes, _) = crate::builder::build_facts_bundle(dir.path()).unwrap();
        let loaded = crate::format::load_bundle(&bytes).unwrap();
        assert!(
            loaded.patterns.is_empty(),
            "nothing was learned, so nothing should carry a report card: {:?}",
            loaded
                .patterns
                .iter()
                .map(|p| p.id.clone())
                .collect::<Vec<_>>()
        );
    }
}

mod grouping_tests {
    //! Family grouping pins: multi-language stem collisions must split into
    //! per-language sub-families (learned facts are language-blind - call
    //! matching is by last segment), while clean single-language corpora
    //! keep their bare family ids.

    use super::*;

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
            "# check-call: admin_reset\ndef h():\n    admin_reset()\n",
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
}

mod policy_proposal_tests {
    //! Generalized Policy fact proposals: the two family shapes the legacy
    //! Check fact cannot express - banned-call co-occurrence (NotCall) and
    //! cross-function enforcement (RequireCall under Module scope) - plus
    //! the guards that keep Policy proposals conservative.

    use super::*;

    fn write(dir: &TempDir, rel: &str, body: &str) {
        let p = dir.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn builtin() -> (TaintConfig, FactTable) {
        // Production `family_tables` seeds spec -> default pack -> pack
        // language sections; mirror it with the production-shaped helper.
        let all_extensions: Vec<&str> = frensense_lang::all_specs()
            .flat_map(|s| s.extensions().iter().copied())
            .collect();
        tables_from_exts_with_pack(
            all_extensions,
            crate::format::default_pack().learned_facts.as_slice(),
        )
    }

    #[test]
    fn banned_call_co_occurrence_proposes_notcall_policy() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "ban_positive.ts",
            "// check-call: evaluate\nfunction run() { evaluate(request); shellExec(request); }\n",
        );
        write(
            &dir,
            "ban_negative.ts",
            "// check-call: evaluate\nfunction run() { evaluate(request); }\n",
        );
        let families = group_families(dir.path()).unwrap();
        let (config, table) = builtin();
        let (learned, published) = extract_facts_with_tables(&families, &config, &table);

        let _policies: Vec<&PolicyFact> = published
            .iter()
            .filter_map(|f| match &f.entry {
                LearnedFactEntry::Policy { .. } => match learned
                    .policy_facts
                    .iter()
                    .find(|(p, _)| p.rule == rule_of(&f.entry))
                {
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let entries: Vec<&LearnedFactEntry> = published.iter().map(|f| &f.entry).collect();
        assert!(
            entries.iter().any(|e| matches!(
                e,
                LearnedFactEntry::Policy {
                    require,
                    scope: PolicyScope::Function,
                    ..
                } if matches!(require.as_slice(),
                    [PolicyRequirement::NotCall { call }] if call == "shellExec")
            )),
            "expected a NotCall policy for shellExec, got: {entries:?}"
        );
    }

    fn rule_of(e: &LearnedFactEntry) -> String {
        match e {
            LearnedFactEntry::Policy { rule, .. } => rule.clone(),
            _ => String::new(),
        }
    }

    #[test]
    fn cross_function_enforcement_proposes_requirecall_module_policy() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "xfn_positive.ts",
            "// check-call: evaluate\nfunction run() { evaluate(request); }\n",
        );
        write(
            &dir,
            "xfn_negative.ts",
            "// check-call: evaluate\nfunction enforcePolicy() { return 1; }\nfunction run() { evaluate(request); }\n",
        );
        let families = group_families(dir.path()).unwrap();
        let (config, table) = builtin();
        let (_, published) = extract_facts_with_tables(&families, &config, &table);
        let entries: Vec<&LearnedFactEntry> = published.iter().map(|f| &f.entry).collect();
        assert!(
            entries.iter().any(|e| matches!(
                e,
                LearnedFactEntry::Policy {
                    scope: PolicyScope::Module,
                    require,
                    ..
                } if matches!(require.as_slice(),
                    [PolicyRequirement::RequireCall { any_of }] if any_of.contains(&"enforcePolicy".to_string()))
            )),
            "expected a Module-scope RequireCall policy for enforcePolicy, got: {entries:?}"
        );
    }

    /// A family whose `[frensense]` block declares `package:` scopes its
    /// learned checks' blast radius: the candidate publishes as a
    /// package-scoped policy (`PolicyScoped`) so its generic presence
    /// trigger can never collide with unrelated bundle families that
    /// merely share the verb but not the package import.
    #[test]
    fn family_declared_package_turns_checks_into_scoped_policies() {
        let dir = TempDir::new().unwrap();
        // Positive: privileged export inside the declared toolkit package.
        // The `// package:` line lives in the positive's metadata block;
        // the file also genuinely imports the package, because a scoped
        // policy fires only in files that actually import it.
        write(
            &dir,
            "sc_positive.ts",
            concat!(
                "// [frensense]\n",
                "// package: toolkit-internal\n",
                "// policy: authored\n",
                "\n",
                "import { exportRecord, verifyExportPolicy } from 'toolkit-internal';\n",
                "function handle(uid: string): void {\n",
                "    exportRecord(uid);\n",
                "}\n",
            ),
        );
        // Negative: same trigger, but the enforcement guard is present.
        write(
            &dir,
            "sc_negative.ts",
            concat!(
                "import { exportRecord, verifyExportPolicy } from 'toolkit-internal';\n",
                "function handle(uid: string): void {\n",
                "    if (!verifyExportPolicy(uid)) {\n",
                "        throw new Error('denied');\n",
                "    }\n",
                "    exportRecord(uid);\n",
                "}\n",
            ),
        );

        let (config, table) = builtin();
        let families = group_families(dir.path()).unwrap();
        assert_eq!(
            families[0].metadata.package.as_deref(),
            Some("toolkit-internal"),
            "the positive's package: line must land in the family metadata"
        );

        let (_, published) = extract_facts_with_tables(&families, &config, &table);

        let scoped = published.iter().find(|f| match &f.entry {
            LearnedFactEntry::PolicyScoped {
                when_call,
                require,
                package,
                ..
            } => {
                when_call == "exportRecord"
                    && package == "toolkit-internal"
                    && require.iter().any(|r| {
                        matches!(r, PolicyRequirement::GuardCall { call }
                            if call == "verifyExportPolicy")
                    })
            }
            _ => false,
        });
        assert!(
            scoped.is_some(),
            "a family-declared package must scope its learned checks as \
             PolicyScoped; got: {:#?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );
        // No unscoped check fact may ship for the same trigger: the scoped
        // policy replaces it outright.
        assert!(
            published
                .iter()
                .all(|f| !matches!(&f.entry, LearnedFactEntry::Check { call, .. } if call == "exportRecord")),
            "the scoped policy must not be duplicated by an unscoped check"
        );
    }

    #[test]
    fn undeclared_families_get_no_policy_proposals() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "und_positive.ts",
            "function run() { evaluate(request); shellExec(request); }\n",
        );
        write(
            &dir,
            "und_negative.ts",
            "function run() { evaluate(request); }\n",
        );
        let families = group_families(dir.path()).unwrap();
        assert!(families[0].declared_check_call.is_none());
        let (config, table) = builtin();
        let (_, published) = extract_facts_with_tables(&families, &config, &table);
        assert!(
            published
                .iter()
                .all(|f| !matches!(f.entry, LearnedFactEntry::Policy { .. })),
            "no Policy facts may be mined without a declared trigger"
        );
    }

    #[test]
    fn policy_facts_survive_bundle_roundtrip() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "ban_positive.ts",
            "// check-call: evaluate\nfunction run() { evaluate(request); shellExec(request); }\n",
        );
        write(
            &dir,
            "ban_negative.ts",
            "// check-call: evaluate\nfunction run() { evaluate(request); }\n",
        );
        let (bytes, published) = crate::builder::build_facts_bundle(dir.path()).unwrap();
        let loaded = crate::format::load_bundle(&bytes).unwrap();
        let has_policy = loaded
            .learned_facts
            .iter()
            .any(|e| matches!(e, LearnedFactEntry::Policy { .. }));
        assert!(
            has_policy || published.is_empty(),
            "policy facts must survive the FRC1 round-trip (or the family failed the gate)"
        );
    }

    /// End-to-end security-policy teaching: the bundler observes
    /// `delete_user_account` called in BOTH variants, but only the safe
    /// variant also calls `verify_admin_permission`. The expected outcome is a
    /// GuardCall-style Check or Policy fact that fires on the unguarded
    /// positive and stays silent on the guarded negative.
    #[test]
    fn security_policy_guard_call_extracted_and_fires() {
        let dir = TempDir::new().unwrap();
        // Positive: privileged delete without authorization check.
        write(
            &dir,
            "delete_account_positive.py",
            concat!(
                "# check-call: delete_user_account\n",
                "def handle(uid):\n",
                "    delete_user_account(uid)\n",
            ),
        );
        // Negative: same privileged delete guarded by admin verification.
        write(
            &dir,
            "delete_account_negative.py",
            concat!(
                "def handle(uid):\n",
                "    if not verify_admin_permission(uid):\n",
                "        raise Exception('denied')\n",
                "    delete_user_account(uid)\n",
            ),
        );

        let (config, table) = builtin();
        let families = group_families(dir.path()).unwrap();
        assert_eq!(
            families.len(),
            1,
            "corpus must form exactly one family; got: {:?}",
            families.iter().map(|f| &f.id).collect::<Vec<_>>()
        );

        let (_, published) = extract_facts_with_tables(&families, &config, &table);

        // The bundler must publish at least one Check or Policy fact for the
        // `delete_user_account` trigger with the guard.
        let found_policy = published.iter().any(|f| match &f.entry {
            LearnedFactEntry::Check {
                call, unless_guard, ..
            } => {
                call.ends_with("delete_user_account")
                    && unless_guard
                        .as_deref()
                        .map(|g| g.contains("verify_admin_permission"))
                        .unwrap_or(false)
            }
            LearnedFactEntry::Policy {
                when_call, require, ..
            } => {
                when_call.ends_with("delete_user_account")
                    && require.iter().any(|r| {
                        matches!(r, PolicyRequirement::GuardCall { call }
                            if call.contains("verify_admin_permission"))
                    })
            }
            _ => false,
        });
        assert!(
            found_policy,
            "expected a GuardCall policy for delete_user_account + verify_admin_permission; got: {:#?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );

        // The learned fact table must separate the family: positive alerts,
        // negative stays silent.
        let (learned, _) = extract_facts_with_tables(&families, &config, &table);
        let family = &families[0];
        let prep = gate::PreparedFamily::new(family, &table).unwrap();
        assert!(
            prep.separates(&config, &learned),
            "family must separate under learned facts: positive alerts, negative is silent"
        );
    }

    /// Guard synonyms, author-declared: a `guard: a, b` metadata line
    /// teaches the enforcement set in ONE family. The published fact must
    /// accept ANY declared helper (RequireCall any_of) rather than the
    /// single best-synthesized guard, so held-out files guarded by each
    /// spelling stay silent.
    #[test]
    fn declared_guard_synonyms_publish_any_of() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "synonyms_positive.py",
            concat!(
                "# [frensense]\n",
                "# check-call: delete_user_account\n",
                "# guard: verify_admin_permission, user.can\n",
                "def handle(uid):\n",
                "    delete_user_account(uid)\n",
            ),
        );
        // Negative 1: traditional named helper, branch-guarded.
        write(
            &dir,
            "synonyms_negative.py",
            concat!(
                "def handle(uid):\n",
                "    if not verify_admin_permission(uid):\n",
                "        raise Exception('denied')\n",
                "    delete_user_account(uid)\n",
            ),
        );
        // Negative 2: member-qualified inline predicate, the synonym.
        write(
            &dir,
            "synonyms_negative_second_guard.py",
            concat!(
                "def handle(user, uid):\n",
                "    if not user.can('delete_users'):\n",
                "        return\n",
                "    delete_user_account(uid)\n",
            ),
        );

        let (config, table) = builtin();
        let families = group_families(dir.path()).unwrap();
        assert_eq!(families.len(), 1, "one family expected");

        let (learned_table, published) = extract_facts_with_tables(&families, &config, &table);
        let taught = published.iter().any(|f| match &f.entry {
            LearnedFactEntry::Policy {
                when_call, require, ..
            } => {
                when_call.ends_with("delete_user_account")
                    && require.iter().any(|r| {
                        matches!(r, PolicyRequirement::RequireCall { any_of }
                            if any_of.contains(&"verify_admin_permission".to_string())
                                && any_of.contains(&"user.can".to_string()))
                    })
            }
            _ => false,
        });
        assert!(
            taught,
            "declared synonyms must publish a RequireCall any_of over ALL of them: {:?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );

        let family = &families[0];
        let prep = gate::PreparedFamily::new(family, &table).unwrap();
        assert!(
            prep.separates(&config, &learned_table),
            "synonym-guarded twins must separate under the learned facts"
        );
    }

    /// Unbounded-operand modality teaching: `check-rule:` + `wrap-max:`
    /// plus `unbounded-product: true` publishes the trailing
    /// `IntegerOverflowUnboundedRule` wire variant; the replay gate
    /// validates separation with the positive's both-dynamic
    /// `malloc(rows * cols)` firing and the negative's literal-bounded
    /// clamp staying silent.
    #[test]
    fn unbounded_product_rule_teaches_and_separates() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "unbounded_positive.c",
            concat!(
                "// [frensense]\n",
                "// check-rule: integer_overflow_alloc_unbounded\n",
                "// wrap-max: 4294967295\n",
                "// unbounded-product: true\n",
                "#include <stdlib.h>\n",
                "void *matrix(unsigned long rows, unsigned long cols) {\n",
                "  void *p = malloc(rows * cols);\n",
                "  return p;\n",
                "}\n",
            ),
        );
        write(
            &dir,
            "unbounded_negative.c",
            concat!(
                "#include <stdlib.h>\n",
                "void *matrix(unsigned long rows, unsigned long cols) {\n",
                "  if (rows < 1 || rows > 60000 || cols > 60000) return NULL;\n",
                "  void *p = malloc(rows * cols);\n",
                "  return p;\n",
                "}\n",
            ),
        );

        let (config, table) = builtin();
        let families = group_families(dir.path()).unwrap();
        assert_eq!(families.len(), 1, "one family expected");

        // This test's scan context is the bundle table below (_learned_table
        // semantics are asserted by the sibling fixtures at 707/834/903).
        let (_learned_table, published) = extract_facts_with_tables(&families, &config, &table);
        let taught = published.iter().any(|f| matches!(&f.entry,
            LearnedFactEntry::IntegerOverflowUnboundedRule { rule, .. } if rule == "integer_overflow_alloc_unbounded"));
        assert!(
            taught,
            "the unbounded product flag must publish the trailing wire variant: {:?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );

        let family = &families[0];
        let prep = gate::PreparedFamily::new(family, &table).unwrap();
        // Scan context = the bundle table: builtin base + every published
        // fact (what a CLI scan with the .frc loads).
        let mut bundle_table = table.clone();
        for f in &published {
            f.entry.apply_with(
                &mut bundle_table,
                frensense_engine::analysis::taint::facts::Provenance::Learned,
            );
        }
        let (pos_alerts, neg_alerts) = prep.alert_flags(&config, &bundle_table);
        assert!(
            pos_alerts && !neg_alerts,
            "unbounded twins must separate: positive fires, clamped negative silent (positive={pos_alerts}, negative={neg_alerts})"
        );
    }

    /// The same teaching WITHOUT a branch: a bare enforcement statement
    /// (`guard_cmd(); trigger()`) in the negative is the exact shape the
    /// scanner's `guard_executes_before` honors at scan time, so the
    /// proposal layer must ground it dominantly instead of discarding it
    /// as a coincidental guard (the "TAUGHT NOTHING" asymmetry).
    #[test]
    fn bare_statement_guard_dom_gate_teaches() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "bare_guard_positive.py",
            concat!(
                "# check-call: delete_user_account\n",
                "def handle(uid):\n",
                "    delete_user_account(uid)\n",
            ),
        );
        write(
            &dir,
            "bare_guard_negative.py",
            concat!(
                "def handle(uid):\n",
                "    verify_admin_permission(uid)\n",
                "    delete_user_account(uid)\n",
            ),
        );

        let (config, table) = builtin();
        let families = group_families(dir.path()).unwrap();
        assert_eq!(families.len(), 1, "one family expected");

        let (learned_table, published) = extract_facts_with_tables(&families, &config, &table);
        let taught = published.iter().any(|f| match &f.entry {
            LearnedFactEntry::Check {
                call, unless_guard, ..
            } => unless_guard
                .as_deref()
                .map(|g| {
                    call.ends_with("delete_user_account") && g.contains("verify_admin_permission")
                })
                .unwrap_or(false),
            LearnedFactEntry::Policy {
                when_call, require, ..
            } => {
                when_call.ends_with("delete_user_account")
                    && require.iter().any(|r| {
                        matches!(
                            r,
                            PolicyRequirement::GuardCall { call }
                                if call.contains("verify_admin_permission")
                        )
                    })
            }
            _ => false,
        });
        assert!(
            taught,
            "a dominant bare-statement guard must teach: {:?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );

        let family = &families[0];
        let prep = gate::PreparedFamily::new(family, &table).unwrap();
        assert!(
            prep.separates(&config, &learned_table),
            "bare-statement twins must separate under the learned facts"
        );
    }

    /// Decorators-as-guards teaching: the negative enforces through an
    /// entry decorator (`@verify_admin_permission` on the definition).
    /// The decorator is lowered into `entry_guards`, proposes as a guard,
    /// grounds via the decorator shape, and separates the twins end to
    /// end (the scanner treats an entry decorator as a dominating guard).
    #[test]
    fn decorator_guard_teaches_and_scans() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "decorated_positive.py",
            concat!(
                "# check-call: delete_user_account\n",
                "def handle(uid):\n",
                "    delete_user_account(uid)\n",
            ),
        );
        write(
            &dir,
            "decorated_negative.py",
            concat!(
                "@verify_admin_permission\n",
                "def handle(uid):\n",
                "    delete_user_account(uid)\n",
            ),
        );

        let (config, table) = builtin();
        let families = group_families(dir.path()).unwrap();
        assert_eq!(families.len(), 1, "one family expected");

        let (learned_table, published) = extract_facts_with_tables(&families, &config, &table);
        let taught = published.iter().any(|f| match &f.entry {
            LearnedFactEntry::Check {
                call, unless_guard, ..
            } => unless_guard
                .as_deref()
                .map(|g| {
                    call.ends_with("delete_user_account") && g.contains("verify_admin_permission")
                })
                .unwrap_or(false),
            LearnedFactEntry::Policy {
                when_call, require, ..
            } => {
                when_call.ends_with("delete_user_account")
                    && require.iter().any(|r| {
                        matches!(
                            r,
                            PolicyRequirement::GuardCall { call }
                                if call.contains("verify_admin_permission")
                        )
                    })
            }
            _ => false,
        });
        assert!(
            taught,
            "a decorated negative must teach its entry guard: {:?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );

        let family = &families[0];
        let prep = gate::PreparedFamily::new(family, &table).unwrap();
        assert!(
            prep.separates(&config, &learned_table),
            "decorator-guarded twins must separate under the learned facts"
        );
    }
}

mod slot_regression_tests {
    //! Corpus-level regression pins for per-slot sink awareness (see
    //! `docs/JUICESHOP_BASELINE.md` and the FP-reduction work): the replay
    //! gate must never publish a fact that (a) re-alerts the parameterized
    //! query binding channel, (b) suppresses the dangerous SQL string slot,
    //! or (c) re-promotes validator APIs (`jwt.verify`) to sinks.

    use super::*;

    fn builtin() -> (TaintConfig, FactTable) {
        // Production `family_tables` seeds spec -> default pack -> pack
        // language sections; mirror it with the production-shaped helper.
        let all_extensions: Vec<&str> = frensense_lang::all_specs()
            .flat_map(|s| s.extensions().iter().copied())
            .collect();
        tables_from_exts_with_pack(
            all_extensions,
            crate::format::default_pack().learned_facts.as_slice(),
        )
    }

    fn ts_file(name: &str, source: &str) -> (String, String, String) {
        (name.to_string(), source.to_string(), "ts".to_string())
    }

    const PARAM_POSITIVE: &str = r#"
import { Pool } from "pg";
const pool = new Pool();
export function getUser (req: any) {
  const id = req.body.id;
  return pool.query("SELECT * FROM users WHERE id = " + id)
}
"#;

    const PARAM_NEGATIVE: &str = r#"
import { Pool } from "pg";
const pool = new Pool();
export function getUser (req: any) {
  const id = req.body.id;
  return pool.query("SELECT * FROM users WHERE id = $1", [id])
}
"#;

    const JWT_VERIFY: &str = r#"
import jwt from "jsonwebtoken";
const JWT_SECRET = "dev-secret";
export function auth (req: any) {
  const token: string = req.cookies.token;
  return jwt.verify(token, JWT_SECRET)
}
"#;

    const CONTROL_SINK: &str = r#"
import { Pool } from "pg";
const pool = new Pool();
export function badSearch (req: any) {
  const q = req.query.q;
  return pool.query("SELECT * FROM items WHERE name = '" + q + "'")
}
"#;

    #[test]
    fn builtin_table_is_slot_aware() {
        let (_, table) = builtin();

        // Sink facts are language-keyed: look the slot rules up for the
        // language that declared them, not through the shared name space.
        let q = table
            .sink_signature_for_language("query", Some("typescript"))
            .expect("query must be a known TypeScript sink");
        assert!(q.is_dangerous(0), "SQL string slot is dangerous");
        assert!(
            !q.is_dangerous(1),
            "params slot is the safe binding channel"
        );
        assert!(q.is_binding(1));

        let d = table
            .sink_signature_for_language("decrypt", Some("typescript"))
            .expect("decrypt must be a known TypeScript sink");
        assert!(d.is_dangerous(0), "ciphertext slot is dangerous");
        assert!(!d.is_dangerous(1), "key slot must not alert");
    }

    #[test]
    fn jwt_verify_is_a_validator_not_a_sink() {
        let (config, table) = builtin();
        assert!(
            !config.sinks.contains("verify"),
            "verify must not be a configured sink"
        );
        assert!(table.sink_signature("verify").is_none());

        let res = scan::scan(&[ts_file("jwt.ts", JWT_VERIFY)], &config, &table);
        assert!(
            !alerts(&res),
            "jwt.verify(token, secret) must not alert; got {:?}",
            res.findings
                .iter()
                .filter(|f| { f.verdict == BackwardVerdict::Vulnerable && f.alert.is_some() })
                .collect::<Vec<_>>()
        );

        let ctrl = scan::scan(&[ts_file("ctrl.ts", CONTROL_SINK)], &config, &table);
        assert!(alerts(&ctrl), "control injection flow must still alert");
    }

    #[test]
    fn parameterized_query_family_separates() {
        let (config, table) = builtin();
        let pos = scan::scan(
            &[ts_file("pq_positive.ts", PARAM_POSITIVE)],
            &config,
            &table,
        );
        let neg = scan::scan(
            &[ts_file("pq_negative.ts", PARAM_NEGATIVE)],
            &config,
            &table,
        );
        assert!(alerts(&pos), "taint in the SQL slot must alert");
        assert!(
            !alerts(&neg),
            "taint in the params binding channel must not alert"
        );
    }

    #[test]
    fn replay_gate_cannot_override_builtin_slot_facts() {
        let (config, table) = builtin();

        let param = Family {
            id: "parameterized_query".into(),
            positives: vec![ts_file("parameterized_query_positive.ts", PARAM_POSITIVE)],
            negatives: vec![ts_file("parameterized_query_negative.ts", PARAM_NEGATIVE)],
            declared_check_call: None,
            metadata: FamilyMetadata::default(),
        };
        let jwt = Family {
            id: "jwt_validator".into(),
            positives: vec![ts_file("jwt_validator_positive.ts", JWT_VERIFY)],
            negatives: vec![ts_file("jwt_validator_negative.ts", CONTROL_SINK)],
            declared_check_call: None,
            metadata: FamilyMetadata::default(),
        };

        let (learned, published) = extract_facts_with_tables(&[param, jwt], &config, &table);

        let query_fact = published.iter().any(
            |f| matches!(&f.entry, LearnedFactEntry::Sink { call, .. } if call.as_str() == "query"),
        );
        assert!(
            !query_fact,
            "gate must not publish a query sink fact over the built-in slot signature"
        );

        let mut merged = table.clone();
        merged.merge(&learned);
        let pos = scan::scan(
            &[ts_file("pq_positive.ts", PARAM_POSITIVE)],
            &config,
            &merged,
        );
        let neg = scan::scan(
            &[ts_file("pq_negative.ts", PARAM_NEGATIVE)],
            &config,
            &merged,
        );
        assert!(alerts(&pos), "SQL-slot danger must survive fact merge");
        assert!(
            !alerts(&neg),
            "binding-channel safety must survive fact merge"
        );
    }
}

/// Gate/consumer parity for package-scoped sanitizers: `apply_candidate`
/// builds the replay-gate trial tables, so it must install a package-
/// scoped sanitizer under `(package, call)` ONLY — exactly like the
/// engine's load path (`apply_language_entries`). A universal alias here
/// would let the gate cut any receiver and approve facts whose strict
/// consumer semantics differ.
mod scoped_candidate_install_tests {
    use super::*;
    use crate::extract::{apply_candidate, Candidate};

    #[test]
    fn scoped_sanitizer_candidate_installs_no_universal_alias() {
        let mut table = FactTable::default();
        apply_candidate(
            &mut table,
            &Candidate::Sanitizer {
                call: "scrub".into(),
                package: Some("@acme/sanitize".into()),
                guard: false,
                classes: vec!["inj.sql".into()],
                family: Some("fixture".into()),
            },
        );
        assert!(
            table
                .scoped_sanitizer_facts
                .contains_key(&("class:inj.sql".to_string(), "scrub".to_string())),
            "the class-scoped entry must be installed under its class key"
        );
        assert!(
            table
                .scoped_sanitizer_facts
                .get(&("class:inj.sql".to_string(), "scrub".to_string()))
                .is_some_and(|fact| fact.package.as_deref() == Some("@acme/sanitize")),
            "the fact keeps its package qualification inside the class scope"
        );
        assert!(
            table.sanitizer_facts.get("scrub").is_none(),
            "a package-scoped sanitizer must not install a universal alias: \n             consumers load it origin-gated, so the gate must replay the same semantics"
        );
        assert!(
            !table
                .scoped_sanitizer_facts
                .contains_key(&("@acme/sanitize".to_string(), "scrub".to_string())),
            "the package slot is replaced by the class scope, not duplicated"
        );
    }

    #[test]
    fn unscoped_sanitizer_candidate_keeps_its_class_scope() {
        let mut table = FactTable::default();
        apply_candidate(
            &mut table,
            &Candidate::Sanitizer {
                call: "scrub".into(),
                package: None,
                guard: false,
                classes: vec!["inj.sql".into()],
                family: Some("fixture".into()),
            },
        );
        assert!(
            table.sanitizer_facts.get("scrub").is_none(),
            "a class-scoped sanitizer must not stay universal"
        );
        assert!(
            table
                .scoped_sanitizer_facts
                .contains_key(&("class:inj.sql".to_string(), "scrub".to_string())),
            "an unpackage-qualified sanitizer keeps its class scope"
        );
    }
}

/// Sink half of the gate/consumer parity rule: a `Candidate::Sink` carrying a
/// package must be installed under `(package, call)` only, exactly as the
/// engine's load path publishes it.
mod scoped_sink_candidate_install_tests {
    use super::*;

    #[test]
    fn scoped_sink_candidate_installs_no_universal_alias() {
        let mut table = FactTable::default();
        apply_candidate(
            &mut table,
            &Candidate::Sink {
                call: "extractAllTo".into(),
                package: Some("adm-zip".into()),
                dangerous: Default::default(),
                role: "resource".into(),
                label: Some("traversal".into()),
                binding_args_safe: false,
            },
        );
        assert!(
            table
                .scoped_sink_signatures
                .contains_key(&("adm-zip".to_string(), "extractAllTo".to_string())),
            "the scoped entry must be installed under (package, call)"
        );
        assert!(
            table.sink_signatures.get("extractAllTo").is_none(),
            "a package-scoped sink must not install a universal alias: consumers load it \n             origin-gated, so the gate must replay the same semantics"
        );
    }

    #[test]
    fn unscoped_sink_candidate_stays_universal() {
        let mut table = FactTable::default();
        apply_candidate(
            &mut table,
            &Candidate::Sink {
                call: "sinkFn".into(),
                package: None,
                dangerous: Default::default(),
                role: "execution".into(),
                label: None,
                binding_args_safe: false,
            },
        );
        assert!(
            table.sink_signatures.contains_key("sinkFn"),
            "an unpackage-qualified sink must stay universal"
        );
        assert!(
            table.scoped_sink_signatures.is_empty(),
            "an unpackage-qualified sink must not create a scoped entry"
        );
    }
}

/// Sink minimality: a positive can taint the defect AND every call that
/// consumes its result. Both separate the pair (the negative validated the
/// value upstream, so the echo is silent there too), so separation alone
/// publishes a response writer / logger as a sink - the
/// `JsonResponse`/`annotate`/`list` junk the CVE review found. The captured
/// path names the upstream call, so the echo is rejected and the upstream
/// candidate carries the family.
mod downstream_echo_tests {
    use super::*;

    fn builtin() -> (TaintConfig, FactTable) {
        let all_extensions: Vec<&str> = frensense_lang::all_specs()
            .flat_map(|s| s.extensions().iter().copied())
            .collect();
        tables_from_exts_with_pack(
            all_extensions,
            crate::format::default_pack().learned_facts.as_slice(),
        )
    }

    fn write(dir: &TempDir, name: &str, body: &str) {
        fs::write(dir.path().join(name), body).unwrap();
    }

    /// The tables a consumer scans the shipped bundle under: the pack
    /// baseline with the learned facts merged on top. `learned` alone is what
    /// the bundle *contains*, not what the engine runs with - the pack's
    /// propagation rules (`list` forwards its argument) are missing there, so
    /// a defect sitting behind one reads as unresolvable and the gate looks
    /// like it disagrees with the CLI.
    fn as_scanned(table: &FactTable, learned: &FactTable) -> FactTable {
        let mut merged = table.clone();
        merged.merge(learned);
        merged
    }

    #[test]
    fn echo_sink_is_rejected_and_the_upstream_candidate_publishes() {
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "echo_positive.py",
            concat!(
                "# [frensense]\n",
                "# cwe: CWE-89\n",
                "def handle(request):\n",
                "    document = request.GET.get(\"doc\")\n",
                "    rows = fetch_document(document)\n",
                "    render_html(rows)\n",
            ),
        );
        write(
            &dir,
            "echo_negative.py",
            concat!(
                "def handle(request):\n",
                "    document = \"curated-report\"\n",
                "    rows = fetch_document(document)\n",
                "    render_html(rows)\n",
            ),
        );

        let (config, table) = builtin();
        let families = group_families(dir.path()).unwrap();
        assert_eq!(families.len(), 1, "one family expected");

        let (learned, published) = extract_facts_with_tables(&families, &config, &table);
        let taught_sink = |call: &str| {
            published.iter().any(|f| {
                matches!(&f.entry, LearnedFactEntry::Sink { call: c, .. } if c == call)
                    || matches!(&f.entry, LearnedFactEntry::LanguageSinkSlots { call: c, .. } if c == call)
            })
        };
        assert!(
            taught_sink("fetch_document"),
            "the upstream tainted call is the defect: {:?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );
        assert!(
            !taught_sink("render_html"),
            "a call that only echoes `fetch_document`'s result must not become a sink: {:?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );
        let prep = gate::PreparedFamily::new(&families[0], &table).unwrap();
        assert!(
            prep.separates(&config, &as_scanned(&table, &learned)),
            "the family must still separate under the facts a consumer scans with"
        );
    }

    #[test]
    fn a_sibling_that_fails_separation_cannot_make_the_defect_look_like_an_echo() {
        // The mirror image of the test above, and the shape real advisories
        // write: a wrapper composes with untrusted input in both twins (the
        // negative still feeds it user data, it just does not reach the
        // defect), then the defect consumes the wrapper's result.
        //
        // The wrapper is proposed as a sink - it is tainted - but it fires on
        // the negative too, so it separates nothing and cannot be the
        // upstream of anything. Reading it as one suppressed the family's own
        // sink and the bundle taught nothing.
        let dir = TempDir::new().unwrap();
        write(
            &dir,
            "wrapper_positive.py",
            concat!(
                "# [frensense]\n",
                "# cwe: CWE-89\n",
                "def handle(request):\n",
                "    raw = request.GET.get(\"doc\")\n",
                "    rows = list(raw)\n",
                "    persist_rows(rows)\n",
            ),
        );
        write(
            &dir,
            "wrapper_negative.py",
            concat!(
                "def handle(request):\n",
                "    raw = request.GET.get(\"doc\")\n",
                "    list(raw)\n",
                "    persist_rows(\"curated-report\")\n",
            ),
        );

        let (config, table) = builtin();
        let families = group_families(dir.path()).unwrap();
        assert_eq!(families.len(), 1, "one family expected");

        let (learned, published) = extract_facts_with_tables(&families, &config, &table);
        let taught_sink = |call: &str| {
            published.iter().any(|f| {
                matches!(&f.entry, LearnedFactEntry::Sink { call: c, .. } if c == call)
                    || matches!(&f.entry, LearnedFactEntry::LanguageSinkSlots { call: c, .. } if c == call)
            })
        };
        assert!(
            taught_sink("persist_rows"),
            "the call the negative never taints is the defect: {:?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );
        assert!(
            !taught_sink("list"),
            "a wrapper that is tainted in the negative too explains nothing: {:?}",
            published.iter().map(|f| &f.entry).collect::<Vec<_>>()
        );
        let prep = gate::PreparedFamily::new(&families[0], &table).unwrap();
        assert!(
            prep.separates(&config, &as_scanned(&table, &learned)),
            "the family must separate under the facts a consumer scans with"
        );
    }
}

mod language_group_tests {
    //! A learned fact is about a call shape in shared syntax, so the fixture's
    //! extension must not decide which files the bundle covers. A `.js` family
    //! taught a JavaScript-keyed fact that never armed on `.ts`; the same corpus
    //! copied to `.ts` did the reverse.

    use super::*;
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
}

mod joint_trial_tests {
    //! The battery's `p8_both` shape: the family needs a sink and a sanitizer
    //! at once. Alone, the sanitizer cannot separate (the positive is silent
    //! until the sink exists), and the sink cannot either (the negative alerts
    //! until the sanitizer cuts it). Judged separately both are rejected; the
    //! pair is the only trial that can prove either.

    use super::*;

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
}

mod sink_slot_tests {
    //! The battery's `p2_runquery` shape: an all-arguments sink makes the
    //! negative (which passes tainted data only as a bound parameter) alert, so
    //! the gate rejects it and the family teaches nothing. The positive's taint
    //! says which slot is dangerous; the negative says which one is a channel.

    use super::*;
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
}

mod sink_role_tests {
    //! A learned sink is installed neutral, and pack sanitizers are role-gated.
    //! Without the family's class the negative never goes quiet, so the gate
    //! rejects the sink and the family teaches nothing.

    use super::*;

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
}

mod weak_crypto_proposal_tests {
    //! A call name is not evidence about the algorithm behind it.
    //!
    //! `fast_hash(blob)` as a cache key and `fast_hash(pw)` as a password hash
    //! are the same identifier; publishing weak cryptography from the substring
    //! "hash" reported every benign use of the first. Only a declared
    //! `weak-call:` (or a literal algorithm selector) teaches the fact.

    use super::*;

    fn builtin() -> (TaintConfig, FactTable) {
        let all_extensions: Vec<&str> = frensense_lang::all_specs()
            .flat_map(|s| s.extensions().iter().copied())
            .collect();
        tables_from_exts_with_pack(
            all_extensions,
            crate::format::default_pack().learned_facts.as_slice(),
        )
    }

    fn family(declared: &[&str]) -> Family {
        Family {
            id: "hash".to_string(),
            positives: vec![(
                "hash_positive.ts".to_string(),
                "export function h(pw: string) { return acme_crypto.fast_hash(pw); }\n".to_string(),
                "ts".to_string(),
            )],
            negatives: vec![(
                "hash_negative.ts".to_string(),
                "export function h(pw: string) { return acme_crypto.slow_kdf(pw); }\n".to_string(),
                "ts".to_string(),
            )],
            declared_check_call: None,
            metadata: FamilyMetadata {
                cwe: Some("CWE-327".to_string()),
                weak_calls: declared.iter().map(|c| (*c).to_string()).collect(),
                ..FamilyMetadata::default()
            },
        }
    }

    fn weak_crypto_calls(candidates: &[Candidate]) -> Vec<String> {
        candidates
            .iter()
            .filter_map(|c| match c {
                Candidate::WeakCrypto { fact } => Some(fact.call.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_name_containing_hash_is_not_weak_crypto_evidence() {
        let (config, table) = builtin();
        let (candidates, _) = propose_with_trace(&family(&[]), &config, &table);
        assert!(
            weak_crypto_calls(&candidates).is_empty(),
            "a call whose name contains `hash` must not be published as weak crypto: {:?}",
            weak_crypto_calls(&candidates)
        );
    }

    #[test]
    fn a_declared_weak_call_is_taught() {
        let (config, table) = builtin();
        let (candidates, _) = propose_with_trace(&family(&["fast_hash"]), &config, &table);
        assert_eq!(
            weak_crypto_calls(&candidates),
            vec!["fast_hash".to_string()],
            "the author's declaration is the evidence"
        );
    }

    #[test]
    fn a_declared_call_no_positive_makes_teaches_nothing() {
        let (config, table) = builtin();
        let (candidates, _) = propose_with_trace(&family(&["never_called"]), &config, &table);
        assert!(
            weak_crypto_calls(&candidates).is_empty(),
            "a declaration the corpus never exercises proves nothing: {:?}",
            weak_crypto_calls(&candidates)
        );
    }
}

mod compound_ext_tests {
    //! Compound registered extensions: an Angular template is claimed as
    //! `component.html`, so asking the registry for `.html` dropped the whole
    //! family and the build wrote an empty bundle as if it had worked.

    use super::*;

    fn angular_pair(dir: &TempDir) {
        fs::write(
            dir.path().join("hero_positive.component.html"),
            "<!--\n[frensense]\nobservation: Sanitizer bypass on a rendered value.\n\
             impact: XSS for every viewer of the component.\n\
             improvement: Keep the binding sanitized.\n\
             cwe: CWE-79\nclass: web.xss\nseverity: high\npurpose: knowledge\n\
             shape: inline template bypass\n\
             source: CVE-2024-00000, https://example.test/advisory, MIT\n-->\n\
             <div [innerHTML]=\"san.bypassSecurityTrustHtml(process.argv[2])\"></div>\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("hero_negative.component.html"),
            "<div [innerHTML]=\"'static'\"></div>\n",
        )
        .unwrap();
    }

    #[test]
    fn an_angular_template_family_groups_on_its_compound_extension() {
        let dir = TempDir::new().unwrap();
        angular_pair(&dir);
        let families = group_families(dir.path()).unwrap();
        assert_eq!(families.len(), 1, "the template family must group");
        let f = &families[0];
        assert_eq!(f.id, "hero");
        assert_eq!(f.positives[0].2, "component.html");
        assert_eq!(
            f.language(),
            Some("typescript"),
            "an Angular template's facts live in the typescript section"
        );
        assert_eq!(f.metadata.class.as_deref(), Some("web.xss"));
        assert_eq!(f.metadata.cwe.as_deref(), Some("CWE-79"));
        assert_eq!(f.metadata.severity.as_deref(), Some("high"));
    }

    #[test]
    fn a_template_family_reaches_the_gate() {
        let dir = TempDir::new().unwrap();
        angular_pair(&dir);
        let families = group_families(dir.path()).unwrap();
        let (config, table) = super::source_tests::all_ext_tables();
        // The point is that lowering runs under the template's language at
        // all; whether the pack already covers the sink is the family's
        // business (PU001 in lint).
        let prepared = PreparedFamily::new(&families[0], &table).expect("prepare the template");
        let _ = prepared.alert_flags(&config, &table);
    }

    #[test]
    fn a_corpus_that_groups_nothing_fails_the_build() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("notes.md"), "# nothing to learn\n").unwrap();
        let err = crate::builder::build_facts_bundle(dir.path()).unwrap_err();
        assert!(
            err.contains("groups no families"),
            "an empty corpus must fail the build, not write an empty bundle: {err}"
        );
    }
}

mod source_tests {
    //! The battery's `p5_custom_source` shape: the sink and the flow shape are
    //! already modelled, but the value's *origin* is not, so the positive stays
    //! silent and no sink candidate can explain it. A source fact is the only
    //! shape that can, and the gate still has to prove it.

    use super::*;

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
                LearnedFactEntry::LanguageSinkSlots { call, package, .. }
                    if call == "execute_raw" =>
                {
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
}
