// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Generalized Policy fact proposals: the two family shapes the legacy
//! Check fact cannot express - banned-call co-occurrence (NotCall) and
//! cross-function enforcement (RequireCall under Module scope) - plus
//! the guards that keep Policy proposals conservative.

use super::prelude::*;

pub(super) fn write(dir: &TempDir, rel: &str, body: &str) {
    let p = dir.path().join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

pub(super) fn builtin() -> (TaintConfig, FactTable) {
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

pub(super) fn rule_of(e: &LearnedFactEntry) -> String {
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
        published.iter().all(
            |f| !matches!(&f.entry, LearnedFactEntry::Check { call, .. } if call == "exportRecord")
        ),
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
