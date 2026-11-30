// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
use super::{checker_rule_cwe, taint_cwe, SinkRole};

/// A cookie finding must be attributable: Secure and HttpOnly are
/// different weaknesses and carry different CWEs.
#[test]
fn cookie_rules_carry_distinct_cwes() {
    assert_eq!(checker_rule_cwe("cookie_secure_missing"), Some("CWE-614"));
    assert_eq!(
        checker_rule_cwe("cookie_httponly_missing"),
        Some("CWE-1004")
    );
}

#[test]
fn taint_role_and_label_pin_the_cwe() {
    assert_eq!(taint_cwe(SinkRole::Xss, None), Some("CWE-79"));
    assert_eq!(taint_cwe(SinkRole::Execution, Some("sql")), Some("CWE-89"));
    assert_eq!(
        taint_cwe(SinkRole::Execution, Some("command")),
        Some("CWE-78")
    );
    assert_eq!(
        taint_cwe(SinkRole::Execution, Some("deserialize")),
        Some("CWE-502")
    );
    assert_eq!(
        taint_cwe(SinkRole::Resource, Some("traversal")),
        Some("CWE-22")
    );
    assert_eq!(
        taint_cwe(SinkRole::Response, Some("redirect")),
        Some("CWE-601")
    );
}

/// Unlabeled sinks never ship without a CWE: they resolve to the broad
/// parent class (CWE-74 injection for execution sinks, CWE-20 improper
/// input validation otherwise) instead of guessing a specific child
/// class. Both are fallback cards, so such findings are not reported at
/// all (see `crate::policy::reports_finding`).
#[test]
fn unlabeled_roles_resolve_to_broad_parent_cwe() {
    assert_eq!(taint_cwe(SinkRole::Execution, None), Some("CWE-74"));
    assert_eq!(taint_cwe(SinkRole::Resource, None), Some("CWE-20"));
    assert_eq!(taint_cwe(SinkRole::Storage, None), Some("CWE-20"));
    assert_eq!(taint_cwe(SinkRole::Validation, None), Some("CWE-20"));
    assert_eq!(taint_cwe(SinkRole::Other, None), Some("CWE-20"));
}

#[test]
fn checker_rules_map_to_their_canonical_cwe() {
    assert_eq!(checker_rule_cwe("weak_hash"), Some("CWE-328"));
    assert_eq!(
        checker_rule_cwe(crate::rules::WEAK_HASH_WRAPPER),
        Some("CWE-328")
    );
    assert_eq!(
        checker_rule_cwe(crate::rules::USE_AFTER_FREE),
        Some("CWE-416")
    );
    assert_eq!(checker_rule_cwe(crate::rules::MEMORY_LEAK), Some("CWE-401"));
    assert_eq!(
        checker_rule_cwe("policy_custom_rule"),
        None,
        "learned rules take their CWE from the bundle pattern overlay"
    );
}
