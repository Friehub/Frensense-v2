// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Predictable randomness in a credential context: the failure mode AI-written
//! scaffolds hit most often (`Math.random()` for a reset token).
//!
//! The rule is gated twice: the call must be a listed PRNG entry point, and
//! the enclosing function or one of its parameters must name a credential.
//! Both halves are needed - `Math.random()` in a UI animation is correct code.

use crate::analysis::taint::facts::{FactTable, seeded_tables};
use crate::checks::check_all;
use crate::harness::lower_source;

fn default_pack(ext: &str) -> FactTable {
    seeded_tables([ext]).1
}

fn rules_for(ext: &str, src: &str) -> Vec<String> {
    let facts = default_pack(ext);
    let fns = lower_source(&format!("test.{ext}"), src, ext).expect("lowering failed");
    check_all(fns.values(), &facts)
        .into_iter()
        .map(|f| f.rule)
        .collect()
}

fn fires(ext: &str, src: &str) -> bool {
    rules_for(ext, src).iter().any(|r| r == "weak_random")
}

#[test]
fn math_random_in_a_token_function_fires() {
    let src = r#"
export function generateResetToken (user: User): string {
  return Math.random().toString(36).slice(2)
}
"#;
    assert!(
        fires("ts", src),
        "Math.random feeding a reset token must fire"
    );
}

#[test]
fn math_random_outside_a_credential_context_stays_silent() {
    let src = r#"
export function jitter (ms: number): number {
  return ms * Math.random()
}
"#;
    assert!(
        !fires("ts", src),
        "a PRNG for UI jitter is not a credential violation"
    );
}

#[test]
fn a_csprng_in_the_same_function_stays_silent() {
    let src = r#"
export function generateToken (): string {
  return crypto.randomUUID()
}
"#;
    assert!(
        !fires("ts", src),
        "the correct API in a credential context must not fire"
    );
}

#[test]
fn a_dotted_rule_does_not_match_an_unrelated_receiver() {
    // `Math.random` is listed with its receiver, so a different `.random()`
    // in a credential function is not the API the pack named.
    let src = r#"
export function generateToken (rng: { random: () => string }): string {
  return rng.random()
}
"#;
    assert!(
        !fires("ts", src),
        "a dotted pack entry must not collapse to its last segment"
    );
}

#[test]
fn python_random_module_in_a_credential_function_fires() {
    let src = r#"
import random

def create_password_reset_token():
    return str(random.random())[2:]
"#;
    assert!(
        fires("py", src),
        "the Mersenne Twister is not a secret source"
    );
}

#[test]
fn python_random_outside_a_credential_context_stays_silent() {
    let src = r#"
import random

def roll_dice():
    return random.randint(1, 6)
"#;
    assert!(
        !fires("py", src),
        "randint for a game is not a credential violation"
    );
}

#[test]
fn a_non_prng_primitive_rule_is_not_credential_gated() {
    // The bare-shape gate must not disarm rules that are weak by themselves:
    // `md5` outside a credential function is still reported.
    let src = r#"
export function checksum (data: string): string {
  return md5(data)
}
"#;
    assert!(rules_for("ts", src).iter().any(|r| r == "weak_hash"));
}
