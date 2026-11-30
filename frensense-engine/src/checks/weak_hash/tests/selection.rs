// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use crate::analysis::taint::facts::FactTable;
use crate::checks::check_all;
use crate::harness::lower_source;

/// Production-seeded table (spec seed -> default pack -> pack language
/// sections): the checks read `FactTable` only, so test fixtures must
/// seed the vocabulary exactly like a production scan
/// (`seeded_tables`) does.
pub(super) fn ts_facts() -> FactTable {
    crate::analysis::taint::facts::seeded_tables(["ts"]).1
}

pub(super) fn check(src: &str) -> Vec<(String, String)> {
    let fns = lower_source("test.ts", src, "ts").expect("lowering failed");
    check_all(fns.values(), &ts_facts())
        .into_iter()
        .map(|f| (f.function, f.rule))
        .collect()
}

pub(super) fn check_with(src: &str, facts: &FactTable) -> Vec<(String, String)> {
    let fns = lower_source("test.ts", src, "ts").expect("lowering failed");
    check_all(fns.values(), facts)
        .into_iter()
        .map(|f| (f.function, f.rule))
        .collect()
}

/// The weakPasswordChallenge shape: `crypto.createHash('md5')`.
#[test]
fn weak_hash_createhash_md5_fires() {
    let src = r#"
import * as crypto from 'crypto'
export function hashPassword (clearTextPassword: string): string {
  return crypto.createHash('md5').update(clearTextPassword).digest('hex')
}
"#;
    let findings = check(src);
    assert!(
        findings.iter().any(|(_, r)| *r == "weak_hash"),
        "expected weak_hash finding, got {findings:?}"
    );
}

/// The disclaimer token is pack knowledge: a literal `false` flag marks
/// the digest as a checksum and silences the rule only while the pack
/// declares that token. Dropping the fact makes the same call fire
/// again, which keeps the vocabulary out of the engine.
#[test]
fn disclaimer_token_is_pack_taught() {
    let src = r#"
import { md5 } from 'crypto'
export function cacheKey (data: string): string {
  return md5(data, false)
}
"#;
    let findings = check(src);
    assert!(
        !findings.iter().any(|(_, r)| *r == "weak_hash"),
        "a checksum flag disclaims security use, got {findings:?}"
    );
    let (_, mut facts) = crate::analysis::taint::facts::seeded_tables(["ts"]);
    facts.weak_hash_disclaimer_tokens.clear();
    let findings = check_with(src, &facts);
    assert!(
        findings.iter().any(|(_, r)| *r == "weak_hash"),
        "without the fact the call is a weak-hash finding again, got {findings:?}"
    );
}

/// SHA-256 is acceptable, no weak_hash finding.
#[test]
fn strong_hash_sha256_does_not_fire() {
    let src = r#"
import * as crypto from 'crypto'
export function hashPassword (clearTextPassword: string): string {
  return crypto.createHash('sha256').update(clearTextPassword).digest('hex')
}
"#;
    let findings = check(src);
    assert!(
        !findings.iter().any(|(_, r)| *r == "weak_hash"),
        "sha256 must not be flagged, got {findings:?}"
    );
}

/// Bare `md5(data)` import style fires.
#[test]
fn bare_md5_call_fires() {
    let src = r#"
import { md5 } from 'hash-wasm'
export function legacy (d: string) { return md5(d) }
"#;
    let findings = check(src);
    assert!(
        findings.iter().any(|(_, r)| *r == "weak_hash"),
        "expected weak_hash finding, got {findings:?}"
    );
}

/// Insecure algorithm selector accepted by a *verifier*:
/// `jwt.verify(token, secret, 'none')` - verification-context fires.
#[test]
fn jwt_verifier_with_insecure_algorithm_fires() {
    let src = r#"
import * as jwt from 'jsonwebtoken'
export function checkToken (token: string, secret: string) {
  return jwt.verify(token, secret, 'none')
}
"#;
    let findings = check(src);
    assert!(
        findings.iter().any(|(_, r)| *r == "insecure_jwt_algorithm"),
        "jwt.verify with 'none' must fire, got {findings:?}"
    );
}

/// Challenge/test harness wrappers that *issue* a token under an
/// insecure algorithm (`jwtChallenge(id, req, 'none', ...)`) are not
/// verifiers accepting `none` - no finding.
#[test]
fn jwt_issuing_wrapper_is_silent() {
    let src = r#"
export function jwtChallenges (req: any) {
  jwtChallenge('jwtUnsignedChallenge', req, 'none', /x/)
}
"#;
    let findings = check(src);
    assert!(
        !findings.iter().any(|(_, r)| *r == "insecure_jwt_algorithm"),
        "token-issuing wrapper must not fire, got {findings:?}"
    );
}

/// A generic digest utility (`const digest = (data) => createHash('md5')`)
/// with no credential context is not a password-KDF shape - the
/// selector rule fires only when the enclosing function/parameters name
/// a credential context (password/secret/token/...). Credential-named
/// wrappers (`hashPassword`) keep firing (covered by
/// `weak_hash_createhash_md5_fires`).
#[test]
fn createhash_md5_without_credential_context_is_silent() {
    let src = r#"
import * as crypto from 'crypto'
export const digest = (data: string) => crypto.createHash('md5').update(data).digest('hex')
"#;
    let findings = check(src);
    assert!(
        !findings.iter().any(|(_, r)| *r == "weak_hash"),
        "non-credential digest utility must be silent, got {findings:?}"
    );
}

/// Clean code produces zero checker findings.
#[test]
fn clean_code_is_silent() {
    let src = r#"
export function add (a: number, b: number): number {
  return a + b
}
"#;
    assert!(check(src).is_empty());
}

/// Non-security code calling an unrelated `.new()` or `.hash()`-like
/// method must not fire (the receiver-qualification guard).
#[test]
fn generic_hash_method_without_security_context_is_silent() {
    let src = r#"
const mapper = { hash: (s: string) => s }
export function process (data: string) {
  return mapper.hash(data)
}
"#;
    let findings = check(src);
    assert!(
        !findings.iter().any(|(_, r)| *r == "weak_hash_wrapper"),
        "unrelated .hash must not fire, got {findings:?}"
    );
}
