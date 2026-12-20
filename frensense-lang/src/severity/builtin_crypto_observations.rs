// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Observation bodies for the crypto-policy rules.
//!
//! Split out of `severity.rs` so the crypto policy vocabulary keeps its own
//! module as the table grows (weak randomness joined it for the AI-mistake
//! pack). Each arm guards on the params it needs, so a finding without them
//! falls through to the generic shape instead of rendering an unfilled
//! placeholder.

/// The crypto rule observation, or `None` when this module does not own it.
pub(super) fn observation(rule: &str, params: &[(&'static str, String)]) -> Option<&'static str> {
    let has = |key: &str| params.iter().any(|(k, _)| *k == key);
    Some(match rule {
        "weak_hash" if has("sel") => {
            "Weak hash primitive '{sel}' selected by `{callee}`, not acceptable \
             for passwords or security-sensitive digests (use bcrypt/argon2/scrypt \
             or SHA-256+)"
        }
        "weak_hash" if has("callee") => {
            "Weak hash function `{callee}`, not acceptable for passwords or \
             security-sensitive digests (use bcrypt/argon2/scrypt or SHA-256+)"
        }
        "weak_random" if has("callee") => {
            "Predictable randomness from `{callee}` in a credential context: the \
             generator is reproducible from its output, so tokens, reset links and \
             session ids built from it can be guessed (use a CSPRNG)"
        }
        "weak_rsa_key_size" if has("min_bits") => {
            "Weak key size passed to `{callee}`: provably below {min_bits} bits \
             (use >= {min_bits} bits for {kind})"
        }
        "insecure_jwt_algorithm" if has("sel") => {
            "Insecure configuration: `{callee}` called with insecure selector '{sel}'"
        }
        "money_float_storage" if has("value") => {
            "Monetary value `{value}` is stored or computed in binary floating \
             point via {mechanism} (use integer minor units or a decimal type)"
        }
        "money_float_equality" if has("left") => {
            "Monetary values are compared for exact equality (`{left} {op} \
             {right}`), where floating-point rounding makes equal totals differ \
             (compare integer minor units or decimals)"
        }
        "money_currency_mixing" if has("left_currency") => {
            "Monetary values in different currencies are combined: `{left}` \
             ({left_currency}) {op} `{right}` ({right_currency}) without an \
             explicit conversion"
        }
        "money_integer_division" if has("left") => {
            "Monetary value `{left}` is divided with integer division (`{left} \
             {op} {right}`), discarding the fractional remainder so the parts \
             do not sum back to the total"
        }
        "money_rounding_drift" if has("value") => {
            "Monetary division `{value}` is rounded via `{mechanism}` without \
             distributing the remainder, so the per-part amounts do not add up \
             to the total"
        }
        "money_truncation" if has("value") => {
            "Monetary value `{value}` is truncated to an integer via \
             `{mechanism}`, dropping its fractional units"
        }
        "route_auth_missing" if has("route") => {
            "Sensitive route `{route}` performs {action} without an effective \
             authentication guard (add middleware/decorator auth or reject \
             unauthenticated requests before the action)"
        }
        _ => return None,
    })
}
