// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
use super::*;

#[test]
fn cwe_maps_to_the_taint_class_it_names() {
    assert_eq!(taint_class_for_cwe("CWE-89").map(|c| c.1), Some("sql"));
    assert_eq!(taint_class_for_cwe("CWE-564").map(|c| c.1), Some("sql"));
    assert_eq!(
        taint_class_for_cwe("CWE-22").map(|c| c.1),
        Some("traversal")
    );
    assert_eq!(
        taint_class_for_cwe("CWE-502").map(|c| c.1),
        Some("deserialize")
    );
    assert_eq!(taint_class_for_cwe("cwe-89").map(|c| c.1), Some("sql"));
}

#[test]
fn cwe_roles_follow_the_class() {
    assert_eq!(
        taint_class_for_cwe("CWE-22").map(|c| c.0),
        Some(SinkRole::Resource)
    );
    assert_eq!(
        taint_class_for_cwe("CWE-79").map(|c| c.0),
        Some(SinkRole::Xss)
    );
    assert_eq!(
        taint_class_for_cwe("CWE-89").map(|c| c.0),
        Some(SinkRole::Execution)
    );
}

#[test]
fn unknown_cwe_names_no_class() {
    assert!(taint_class_for_cwe("CWE-20").is_none());
    assert!(taint_class_for_cwe("").is_none());
}

#[test]
fn classified_cwe_satisfies_the_reportability_predicate() {
    let (role, slug) = taint_class_for_cwe("CWE-89").expect("sql class");
    assert!(names_vulnerability_class(Some(slug), role, false));
    assert!(!names_vulnerability_class(None, SinkRole::Other, false));
}
