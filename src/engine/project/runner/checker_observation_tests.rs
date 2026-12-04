// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Checker-observation tests for the project runner.

use crate::engine::Engine;

fn scan_temp(name: &str, file: &str, source: &str) -> Vec<crate::Advisory> {
    let dir = std::env::temp_dir().join(format!("frensense-obs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join(file), source).expect("write");
    Engine::new().run(&dir.join(file)).expect("scan")
}

/// The origin step carries its location into the advisory, so SARIF's
/// first codeFlow step is a real region rather than `location: null`.
#[test]
fn taint_steps_locate_the_origin() {
    let advisories = scan_temp(
        "origin",
        "app.py",
        "import os\nfrom flask import request\n\ndef run():\n    os.system(request.args['c'])\n",
    );
    let a = advisories
        .iter()
        .find(|a| a.rule_id.starts_with("taint."))
        .expect("taint finding");
    let (desc, location) = a.taint_steps.first().expect("origin step");
    assert!(desc.starts_with("source:"), "{desc}");
    assert!(location.is_some(), "origin step has no location: {desc}");
}

#[test]
fn bare_weak_hash_renders_lang_observation() {
    let advisories = scan_temp(
        "bare",
        "app.py",
        "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n",
    );
    assert_eq!(advisories.len(), 1, "{advisories:?}");
    assert_eq!(
        advisories[0].observation,
        "Weak hash function `md5`, not acceptable for passwords or security-sensitive \
         digests (use bcrypt/argon2/scrypt or SHA-256+)"
    );
    assert_eq!(advisories[0].title, "Weak hash function");
    assert_eq!(advisories[0].rule_id, "check.weak-hash");
    assert_eq!(
        advisories[0].tags,
        [
            "checker",
            "weak_hash",
            "policy",
            "provenance:spec",
            "CWE-328"
        ]
    );
}

#[test]
fn selector_weak_hash_renders_selected_primitive() {
    let advisories = scan_temp(
        "selector",
        "app.ts",
        "import { createHash } from \"crypto\";\n\n\
         export function hashPassword(pw: string) {\n  \
         return createHash(\"md5\").update(pw).digest(\"hex\");\n}\n",
    );
    let finding = advisories
        .iter()
        .find(|a| a.tags.iter().any(|t| t == "weak_hash"))
        .expect("weak_hash finding");
    assert_eq!(
        finding.observation,
        "Weak hash primitive 'md5' selected by `createHash`, not acceptable \
         for passwords or security-sensitive digests (use bcrypt/argon2/scrypt \
         or SHA-256+)"
    );
}

#[test]
fn credential_kdf_renders_lang_observation() {
    let advisories = scan_temp(
        "kdf",
        "app.ts",
        "export function storePassword (clearTextPassword: string) {\n  \
         return security.hash(clearTextPassword)\n}\n",
    );
    let finding = advisories
        .iter()
        .find(|a| a.tags.iter().any(|t| t == "credential_kdf_policy"))
        .expect("credential_kdf_policy finding");
    assert_eq!(
        finding.observation,
        "Credential `hash` call receives a plaintext password, password storage \
         must use a memory-hard KDF (bcrypt/argon2/scrypt), not a fast digest \
         wrapper."
    );
}

#[test]
fn taint_finding_carries_stable_rule_id_cwe_and_card_advice() {
    let advisories = scan_temp(
        "taint-card",
        "app.py",
        "import os\nfrom flask import request\n\ndef run():\n    os.system(request.args['c'])\n",
    );
    let a = advisories
        .iter()
        .find(|a| a.rule_id.starts_with("taint."))
        .expect("taint finding");
    assert_eq!(a.rule_id, "taint.command-injection");
    assert_eq!(a.cwe(), ["CWE-78"]);
    assert!(a.title.starts_with("OS command injection: "), "{}", a.title);
    assert!(
        a.improvement.contains("without a shell"),
        "{}",
        a.improvement
    );
    assert!(
        !a.rule_id.contains(' ') && !a.rule_id.contains('`'),
        "rule id must not contain finding text: {}",
        a.rule_id
    );
}
