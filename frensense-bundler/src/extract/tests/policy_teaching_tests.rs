// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! End-to-end policy teaching: the shapes a bundle can prove.

use super::policy_proposal_tests::{builtin, write};
use super::prelude::*;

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
            "# [frensense]\n",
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
            "# [frensense]\n",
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
            .map(|g| call.ends_with("delete_user_account") && g.contains("verify_admin_permission"))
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
            "# [frensense]\n",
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
            .map(|g| call.ends_with("delete_user_account") && g.contains("verify_admin_permission"))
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
