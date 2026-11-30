// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
use super::*;

#[test]
fn checker_rule_tier_mapping() {
    assert_eq!(
        checker_rule_tier("cookie_httponly_missing"),
        RuleTier::Hygiene
    );
    assert_eq!(checker_rule_tier("cookie_secure_missing"), RuleTier::Stable);
    assert_eq!(
        checker_rule_tier(crate::rules::USE_AFTER_FREE),
        RuleTier::Stable
    );
}

#[test]
fn profile_includes_tier_coverage() {
    let def = Profile::Default;
    assert!(def.includes_tier(RuleTier::Stable));
    assert!(!def.includes_tier(RuleTier::Beta));
    assert!(!def.includes_tier(RuleTier::Experimental));
    assert!(!def.includes_tier(RuleTier::Hygiene));

    let rec = Profile::Recommended;
    assert!(rec.includes_tier(RuleTier::Stable));
    assert!(rec.includes_tier(RuleTier::Beta));
    assert!(!rec.includes_tier(RuleTier::Experimental));
    assert!(!rec.includes_tier(RuleTier::Hygiene));

    let strict = Profile::Strict;
    assert!(strict.includes_tier(RuleTier::Stable));
    assert!(strict.includes_tier(RuleTier::Beta));
    assert!(strict.includes_tier(RuleTier::Experimental));
    assert!(strict.includes_tier(RuleTier::Hygiene));
}

#[test]
fn profile_parse_and_str() {
    assert_eq!(Profile::parse("default").unwrap(), Profile::Default);
    assert_eq!(Profile::parse("RECOMMENDED").unwrap(), Profile::Recommended);
    assert_eq!(Profile::parse("strict").unwrap(), Profile::Strict);
    assert!(Profile::parse("unknown").is_err());

    assert_eq!(Profile::Default.as_str(), "default");
    assert_eq!(Profile::Recommended.as_str(), "recommended");
    assert_eq!(Profile::Strict.as_str(), "strict");
}

#[test]
fn tier_parse_and_str() {
    assert_eq!(RuleTier::parse("stable"), Some(RuleTier::Stable));
    assert_eq!(RuleTier::parse("BETA"), Some(RuleTier::Beta));
    assert_eq!(
        RuleTier::parse("experimental"),
        Some(RuleTier::Experimental)
    );
    assert_eq!(RuleTier::parse("hygiene"), Some(RuleTier::Hygiene));
    assert_eq!(RuleTier::parse("other"), None);

    assert_eq!(RuleTier::Stable.as_str(), "stable");
    assert_eq!(RuleTier::Beta.as_str(), "beta");
    assert_eq!(RuleTier::Experimental.as_str(), "experimental");
    assert_eq!(RuleTier::Hygiene.as_str(), "hygiene");

    assert_eq!(RuleTier::Stable.required_profile(), "default");
    assert_eq!(RuleTier::Beta.required_profile(), "recommended");
    assert_eq!(RuleTier::Experimental.required_profile(), "strict");
    assert_eq!(RuleTier::Hygiene.required_profile(), "strict");
}
