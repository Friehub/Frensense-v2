// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Predictable PRNG entry points, per language.
//!
//! The rule fires only inside a credential-named context (`generateToken`,
//! `createResetLink`) because the same call is benign in a game, a jitter or
//! a sampling routine. Only entry points whose receiver is unambiguous are
//! listed: Go's `math/rand` and `crypto/rand` share `Read`/`Int`, so a
//! bare-name entry would flag the correct API; those languages need
//! receiver-qualified matching before they can join this table.

use frensense_engine::analysis::taint::facts::WeakPrimitiveRule;

fn rule(calls: &[&str]) -> WeakPrimitiveRule {
    WeakPrimitiveRule {
        rule_id: "weak_random".to_string(),
        selector_calls: Vec::new(),
        bare_calls: calls.iter().map(|s| s.to_string()).collect(),
        selector_slot: 0,
        weak_selectors: Vec::new(),
        requires_credential_context: true,
        severity: "high".to_string(),
        message: String::new(),
    }
}

pub(crate) fn weak_random_rules() -> Vec<WeakPrimitiveRule> {
    vec![
        // JavaScript / TypeScript: `Math.random()` is an xorshift-style PRNG
        // seeded by the engine, predictable from a few consecutive outputs.
        rule(&["Math.random"]),
        // Python: the `random` module is Mersenne Twister, recoverable from
        // 624 consecutive outputs.
        rule(&[
            "random.random",
            "random.randint",
            "random.randrange",
            "random.getrandbits",
            "random.choice",
            "random.choices",
            "random.sample",
            "random.uniform",
        ]),
    ]
}
