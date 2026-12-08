// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
use super::checker_advisory;
use super::policy_violation_detail;

fn observation(rule: &str, params: &[(&'static str, String)]) -> String {
    checker_advisory(None, rule, "handler", "a.ts", 7, params).5
}

/// A policy finding's observation names the call, its target and the failed
/// requirement instead of dumping `finding_kind=policy` at the reader (#243).
#[test]
fn policy_params_render_as_the_trigger_and_its_failed_requirement() {
    let params = [
        ("finding_kind", "policy".to_string()),
        ("policy_call", "response.set_cookie".to_string()),
        ("policy_target", "sid".to_string()),
        ("policy_unmet", "named_arg_missing".to_string()),
        ("policy_arg", "secure".to_string()),
        ("policy_expected", "true".to_string()),
    ];
    assert_eq!(
        policy_violation_detail(&params).as_deref(),
        Some(r#"Triggered by `response.set_cookie` ("sid"): `secure` is not set."#)
    );
    assert_eq!(
        observation("cookie_secure_missing", &params),
        r#"Triggered by `response.set_cookie` ("sid"): `secure` is not set."#
    );
}

/// A presence-only policy has no failed requirement to name, so the detail
/// names the call alone rather than inventing an argument.
#[test]
fn presence_only_policy_detail_names_the_call_alone() {
    let params = [
        ("finding_kind", "policy".to_string()),
        ("policy_call", "redirect".to_string()),
    ];
    assert_eq!(
        policy_violation_detail(&params).as_deref(),
        Some("Triggered by `redirect`.")
    );
}

/// A non-policy finding has no detail; its observation stays the rule id and
/// params the template already rendered.
#[test]
fn non_policy_findings_have_no_detail() {
    assert_eq!(policy_violation_detail(&[("callee", "md5".into())]), None);
}

#[test]
fn weak_hash_selector_shape_renders_selected_primitive() {
    let obs = observation(
        "weak_hash",
        &[("callee", "createHash".into()), ("sel", "md5".into())],
    );
    assert_eq!(
        obs,
        "Weak hash primitive 'md5' selected by `createHash`, not acceptable \
         for passwords or security-sensitive digests (use bcrypt/argon2/scrypt \
         or SHA-256+)"
    );
}

#[test]
fn weak_hash_bare_shape_renders_bare_call() {
    let obs = observation("weak_hash", &[("callee", "md5".into())]);
    assert_eq!(
        obs,
        "Weak hash function `md5`, not acceptable for passwords or \
         security-sensitive digests (use bcrypt/argon2/scrypt or SHA-256+)"
    );
}

#[test]
fn weak_hash_wrapper_and_key_size_render_params() {
    let wrapper = observation("weak_hash_wrapper", &[("path", "vault.hash".into())]);
    assert_eq!(
        wrapper,
        "Password hashing routed through opaque wrapper `vault.hash`, verify it \
         uses bcrypt/argon2/scrypt, not MD5/SHA-1"
    );
    let key = observation(
        "weak_rsa_key_size",
        &[
            ("callee", "generateKey".into()),
            ("min_bits", "128".into()),
            ("kind", "symmetric keys".into()),
        ],
    );
    assert_eq!(
        key,
        "Weak key size passed to `generateKey`: provably below 128 bits \
         (use >= 128 bits for symmetric keys)"
    );
}

#[test]
fn insecure_config_selector_renders_literal() {
    let obs = observation(
        "insecure_jwt_algorithm",
        &[("callee", "jwt".into()), ("sel", "none".into())],
    );
    assert_eq!(
        obs,
        "Insecure configuration: `jwt` called with insecure selector 'none'"
    );
}

#[test]
fn unknown_rule_ids_fall_back_to_generic_observation_with_params() {
    let obs = observation(
        "learned_md5_policy",
        &[("callee", "createHash".into()), ("sel", "md5".into())],
    );
    assert_eq!(
        obs,
        "learned_md5_policy violated in `handler` at a.ts:7 \
         (callee=createHash, sel=md5)."
    );
}

#[test]
fn guard_rules_render_verbatim_prose() {
    let seg = &[("seg", "includes".into())];
    assert_eq!(
        observation(crate::rules::SUBSTRING_ALLOWLIST_GUARD, seg),
        "Allowlist validation uses substring containment `includes`, bypassable by \
         embedding an allowed URL inside an attacker host \
         (`https://evil.com?https://allowed`). Use exact-match or \
         parse-and-compare-origin instead."
    );
    assert_eq!(
        observation(
            crate::rules::CREDENTIAL_KDF_POLICY,
            &[("seg", "hash".into())]
        ),
        "Credential `hash` call receives a plaintext password, password storage \
         must use a memory-hard KDF (bcrypt/argon2/scrypt), not a fast digest \
         wrapper."
    );
    assert_eq!(
        observation(crate::rules::ALLOWLIST_DEFINITION_BYPASSABLE, &[]),
        "Allowlist `handler` is enforced by substring containment elsewhere in \
         the program, any URL embedding one of these entries passes the guard \
         (`https://evil.com?https://allowed`). Enforce origin-exact matching at \
         the guard."
    );
}

#[test]
fn memory_safety_templates_render_params() {
    let name = &[("name", "p".into())];
    assert_eq!(
        observation(crate::rules::USE_AFTER_FREE, name),
        "`p` is used after the memory it points to was freed \
         (free-then-use). Remove the use or the free."
    );
    assert_eq!(
        observation(crate::rules::DOUBLE_FREE, name),
        "`p` is freed twice (double-free). Remove the second \
         free or null the pointer after the first."
    );
    assert_eq!(
        observation(crate::rules::UNINITIALIZED_FREE, name),
        "`p` is freed without guaranteed initialization \
         (uninitialized pointer free). Initialize before use."
    );
    let leak = &[("alloc", "p".into())];
    assert_eq!(
        observation(crate::rules::MEMORY_LEAK, leak),
        "Memory leak: `p` result in `handler` is never released, \
         returned, or stored before the function returns"
    );
}

#[test]
fn out_of_bounds_templates_pick_shape_by_params() {
    let index = &[
        ("index", "[0, 3]".into()),
        ("buffer", "data".into()),
        ("capacity", "[0, 7]".into()),
    ];
    assert_eq!(
        observation(crate::rules::OUT_OF_BOUNDS_ACCESS, index),
        "Out-of-bounds access: index [0, 3] for buffer `data` is negative"
    );
    assert_eq!(
        observation(crate::rules::BUFFER_OVERFLOW, index),
        "Buffer overflow: index [0, 3] exceeds buffer `data` capacity [0, 7]"
    );
    assert_eq!(
        observation(crate::rules::OUT_OF_BOUNDS_READ, index),
        "Out-of-bounds read: index [0, 3] exceeds buffer `data` capacity [0, 7]"
    );
    let size = &[
        ("size", "[0, 63]".into()),
        ("buffer", "dst".into()),
        ("capacity", "[0, 7]".into()),
    ];
    assert_eq!(
        observation(crate::rules::BUFFER_OVERFLOW, size),
        "Buffer overflow: write size [0, 63] exceeds destination buffer `dst` \
         capacity [0, 7]"
    );
    assert_eq!(
        observation(crate::rules::OUT_OF_BOUNDS_READ, size),
        "Out-of-bounds read: read size [0, 63] exceeds source buffer `dst` \
         capacity [0, 7]"
    );
}

#[test]
fn integer_overflow_and_schema_templates_render_params() {
    let ovf = &[
        ("message", "Allocation size overflow".into()),
        ("lhs", "count".into()),
        ("al", "0".into()),
        ("ah", "8".into()),
        ("rhs", "size".into()),
        ("bl", "0".into()),
        ("bh", "9223372036854775807".into()),
        ("threshold", "18446744073709551615".into()),
        ("allocator", "buf".into()),
    ];
    assert_eq!(
        observation(crate::rules::INTEGER_OVERFLOW_ALLOC, ovf),
        "Allocation size overflow: `count` (0..8) * `size` (0..9223372036854775807) \
         can wrap past 18446744073709551615, undersizing the `buf` result"
    );
    assert_eq!(
        observation(
            crate::rules::UNBOUNDED_NUMBER_SCHEMA,
            &[("text", "maximum 10 percent".into())]
        ),
        "Schema declares a numeric policy in prose (`maximum 10 percent`) but the \
         builder chain applies no `.max()`/`.min()` enforcement, the declared bound \
         is decorative. Add the constraint to the schema and validate in the handler."
    );
}

#[test]
fn registry_rules_keep_their_advisory_and_use_generic_observation() {
    let path = std::path::Path::new("a.c");
    let spec = crate::spec_for_path(path);
    let (level, title, _, _, _, obs) =
        checker_advisory(spec, crate::rules::BUFFER_OVERFLOW, "f", "a.c", 3, &[]);
    assert_eq!(level, super::Severity::Critical);
    assert_eq!(title, "Memory safety violation: buffer_overflow (f)");
    assert_eq!(obs, "buffer_overflow violated in `f` at a.c:3.");
}
