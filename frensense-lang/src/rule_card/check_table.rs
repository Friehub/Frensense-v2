// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Built-in checker rule cards keyed by rule id, split out of `rule_card.rs` to keep each module one table.

use super::{card, RuleCard};

/// Non-dataflow checker cards, keyed by checker rule id.
pub(super) static CHECK: &[(&str, RuleCard)] = &[
    (
        "http_boundary_unmatched_route",
        card(
            "check.http-boundary-unmatched-route",
            "Client request with no matching route",
            &["CWE-436"],
            "The client asks for a path no handler in the scanned program serves, so the two runtimes disagree on the contract.",
            "Register the route, or correct the client's path: a rename on one side leaves a dead endpoint on the other.",
        ),
    ),
    (
        "authz_object_access_unproven",
        card(
            "check.authz-object-access",
            "Broken object-level authorization",
            &["CWE-639", "CWE-862"],
            "The record is loaded by a request-supplied key with no proof that it belongs to the caller.",
            "Scope the query to the authenticated principal, or compare the record's owner with it and reject before using it.",
        ),
    ),
    (
        "authz_object_access_contradicted",
        card(
            "check.authz-object-access-contradicted",
            "Authorization check compares request data",
            &["CWE-863"],
            "The ownership check compares the record against another request value, which the caller controls.",
            "Compare the record's owner with the authenticated principal, not with a request field.",
        ),
    ),
    (
        "money_float_storage",
        card(
            "check.money-float-storage",
            "Money stored as binary floating point",
            &["CWE-682"],
            "A monetary value is parsed into or declared as a binary float, which cannot represent decimal amounts exactly.",
            "Store money in integer minor units (cents) or a decimal type, not float/double/number.",
        ),
    ),
    (
        "money_float_equality",
        card(
            "check.money-float-equality",
            "Exact comparison of monetary floats",
            &["CWE-697"],
            "Monetary values are compared for exact equality, where binary rounding makes equal totals differ.",
            "Compare integer minor units or decimal values, or use an explicit tolerance for floats.",
        ),
    ),
    (
        "money_currency_mixing",
        card(
            "check.money-currency-mixing",
            "Monetary values of different currencies combined",
            &["CWE-682"],
            "Arithmetic or a comparison combines amounts denominated in different currencies without conversion.",
            "Convert both operands to one currency with an explicit exchange rate before combining or comparing them.",
        ),
    ),
    (
        "money_integer_division",
        card(
            "check.money-integer-division",
            "Integer division of a monetary amount",
            &["CWE-682"],
            "Dividing a monetary value with integer division discards the fractional remainder, so parts do not sum back to the total.",
            "Divide in a decimal/high-precision representation or distribute the remainder (largest-remainder allocation) across the parts.",
        ),
    ),
    (
        "money_rounding_drift",
        card(
            "check.money-rounding-drift",
            "Rounded monetary division loses the remainder",
            &["CWE-682"],
            "A monetary total is divided and the per-part amount rounded without distributing the remainder, so the parts do not add up to the total.",
            "Allocate in minor units and distribute the remaining cents (for example the first N parts get one extra cent).",
        ),
    ),
    (
        "money_truncation",
        card(
            "check.money-truncation",
            "Monetary value truncated to an integer",
            &["CWE-681"],
            "Converting a monetary value with floor/trunc/int drops its fractional units instead of rounding or preserving them.",
            "Keep the amount in integer minor units (cents) or round explicitly with a documented policy.",
        ),
    ),
    (
        "route_auth_missing",
        card(
            "check.route-auth-missing",
            "Sensitive route without authentication",
            &["CWE-306", "CWE-862"],
            "The route exposes a sensitive action or request data without an effective authentication guard.",
            "Add an authentication guard at the route entry or reject unauthenticated requests before the sensitive operation.",
        ),
    ),
    (
        "weak_hash",
        card(
            "check.weak-hash",
            "Weak hash function",
            &["CWE-328"],
            "MD5 and SHA-1 are broken for security use and fast enough to brute-force.",
            "Use SHA-256 or better for digests, and bcrypt, scrypt or argon2 for passwords.",
        ),
    ),
    (
        "weak_random",
        card(
            "check.weak-random",
            "Predictable randomness",
            &["CWE-330"],
            "A general-purpose PRNG is predictable from its output and is not a source of secrets.",
            "Use a cryptographic RNG (`crypto.randomUUID`, `secrets.token_urlsafe`, `crypto/rand`).",
        ),
    ),
    (
        "weak_hash_wrapper",
        card(
            "check.weak-hash-wrapper",
            "Password hashed through a wrapper",
            &["CWE-328"],
            "The wrapper may use a fast or broken digest for passwords.",
            "Confirm the wrapper uses bcrypt, scrypt or argon2.",
        ),
    ),
    (
        "learned_broken_hash_func",
        card(
            "check.weak-hash-function",
            "Weak hash function",
            &["CWE-328"],
            "The function is known to use a broken digest.",
            "Replace it with SHA-256 or better, or a password KDF for passwords.",
        ),
    ),
    (
        "weak_rsa_key_size",
        card(
            "check.weak-rsa-key-size",
            "RSA key too short",
            &["CWE-326"],
            "Keys under 2048 bits can be factored with modest resources.",
            "Generate RSA keys of at least 2048 bits (3072 recommended).",
        ),
    ),
    (
        "learned_weak_cipher_des",
        card(
            "check.weak-cipher",
            "Weak cipher",
            &["CWE-327"],
            "DES and similar ciphers are broken or too small to be secure.",
            "Use AES-GCM or ChaCha20-Poly1305.",
        ),
    ),
    (
        "insecure_jwt_algorithm",
        card(
            "check.insecure-jwt-algorithm",
            "Insecure JWT algorithm",
            &["CWE-347"],
            "The `none` algorithm or an unchecked algorithm lets attackers forge tokens.",
            "Pin the verification algorithm to a strong one such as RS256 or ES256.",
        ),
    ),
    (
        "credential_kdf_policy",
        card(
            "check.password-kdf",
            "Password not hashed with a password KDF",
            &["CWE-916"],
            "Fast digests let attackers test billions of guesses per second.",
            "Hash passwords with bcrypt, scrypt or argon2 and a per-password salt.",
        ),
    ),
    (
        "use_after_free",
        card(
            "check.use-after-free",
            "Use after free",
            &["CWE-416"],
            "Memory is used after it has been released.",
            "Do not use the pointer after free, and set it to NULL after releasing it.",
        ),
    ),
    (
        "double_free",
        card(
            "check.double-free",
            "Double free",
            &["CWE-415"],
            "Memory is released twice, corrupting the allocator.",
            "Free each allocation exactly once; set the pointer to NULL after freeing.",
        ),
    ),
    (
        "uninitialized_free",
        card(
            "check.uninitialized-free",
            "Free of uninitialized pointer",
            &["CWE-908"],
            "Freeing an uninitialized pointer corrupts memory.",
            "Initialize pointers to NULL or a valid allocation before they can be freed.",
        ),
    ),
    (
        "buffer_overflow",
        card(
            "check.buffer-overflow",
            "Buffer overflow",
            &["CWE-120"],
            "A write can run past the end of the buffer.",
            "Bound the write by the buffer size.",
        ),
    ),
    (
        "out_of_bounds_read",
        card(
            "check.out-of-bounds-read",
            "Out-of-bounds read",
            &["CWE-125"],
            "An index or length can exceed the buffer.",
            "Check the index against the buffer length before reading.",
        ),
    ),
    (
        "out_of_bounds_access",
        card(
            "check.out-of-bounds-write",
            "Out-of-bounds write",
            &["CWE-787"],
            "An index or length can exceed the buffer.",
            "Check the index against the buffer length before writing.",
        ),
    ),
    (
        "integer_overflow_alloc",
        card(
            "check.integer-overflow-allocation",
            "Integer overflow in allocation size",
            &["CWE-190"],
            "The size computation can wrap, allocating less memory than later code uses.",
            "Check the multiplication for overflow before allocating, or use a checked or calloc-style API.",
        ),
    ),
    (
        "memory_leak",
        card(
            "check.memory-leak",
            "Memory leak",
            &["CWE-401"],
            "Allocated memory is never released on some path.",
            "Free the allocation on every path, or return or store it intentionally.",
        ),
    ),
    (
        "substring_allowlist_guard",
        card(
            "check.substring-allowlist",
            "Allowlist checked by substring",
            &["CWE-20"],
            "A substring test is satisfied by hostile values such as `evil.com/trusted.com`.",
            "Parse the URL and compare the exact host against the allowlist.",
        ),
    ),
    (
        "guard_bypass",
        card(
            "check.guard-bypass",
            "Bypassable validation guard",
            &["CWE-20"],
            "The guard accepts inputs it was meant to reject.",
            "Compare against an exact allowlist after parsing, not with contains/startsWith.",
        ),
    ),
    (
        "allowlist_definition_bypassable",
        card(
            "check.permissive-allowlist",
            "Permissive allowlist",
            &["CWE-183"],
            "The allowlist is too loose to contain a hostile value.",
            "List exact hosts or paths and compare for equality.",
        ),
    ),
    (
        "unbounded_number_schema",
        card(
            "check.unbounded-number",
            "Numeric input without bounds",
            &["CWE-1284"],
            "A number accepted without min/max can be negative, huge, or non-finite.",
            "Declare minimum and maximum (and integer-ness) in the schema.",
        ),
    ),
    (
        "schema_policy",
        card(
            "check.schema-validation",
            "Input schema too permissive",
            &["CWE-20"],
            "Input is accepted without a strict schema.",
            "Validate request data against a strict schema before using it.",
        ),
    ),
    (
        "cookie_secure_missing",
        card(
            "check.cookie-secure-missing",
            "Cookie without Secure flag",
            &["CWE-614"],
            "The cookie can be sent over plain HTTP and intercepted.",
            "Set Secure=True (and SameSite) on cookies that carry session data.",
        ),
    ),
    (
        "cookie_httponly_missing",
        card(
            "check.cookie-httponly-missing",
            "Cookie without HttpOnly flag",
            &["CWE-1004"],
            "Page scripts can read the cookie, so XSS can steal it.",
            "Set HttpOnly=True on cookies that do not need script access.",
        ),
    ),
    (
        "policy_open_redirect",
        card(
            "check.open-redirect-policy",
            "Unvalidated redirect target",
            &["CWE-601"],
            "A redirect uses a target that was not checked against an allowlist.",
            "Validate the redirect target against relative paths or allowed hosts first.",
        ),
    ),
    (
        "policy_banned_insecure_transport",
        card(
            "check.insecure-transport",
            "Insecure transport",
            &["CWE-319"],
            "Data is sent without TLS and can be read or altered in transit.",
            "Use https:// (or TLS-enabled clients) and keep certificate verification on.",
        ),
    ),
    (
        "policy_require_secure_algorithm",
        card(
            "check.insecure-algorithm",
            "Insecure algorithm selected",
            &["CWE-327"],
            "The selected algorithm is not considered secure.",
            "Choose a current algorithm (AES-GCM, SHA-256+, Ed25519).",
        ),
    ),
    (
        "regex",
        card(
            "check.regex-dos",
            "Regular-expression denial of service",
            &["CWE-1333"],
            "The pattern can backtrack exponentially on crafted input.",
            "Simplify the pattern, bound the input length, or use a linear-time engine.",
        ),
    ),
    (
        "function_complexity",
        card(
            "check.function-complexity",
            "Function too complex",
            &["CWE-1121"],
            "Control flow this tangled is hard to review, and defects hide in branches nobody re-reads.",
            "Split the function into smaller single-purpose pieces until every path is reviewable.",
        ),
    ),
];
