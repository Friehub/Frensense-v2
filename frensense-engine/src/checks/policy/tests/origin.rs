// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Package-scoped policy triggers and the origin evidence they accept.
//!
//! A framework policy (`package: flask`) must fire on the framework's own call
//! shape and stay quiet on an app-local function that happens to share the
//! method name. Requiring the *receiver* to resolve through the import table
//! did neither: `response.set_cookie(..)` takes its receiver from a parameter,
//! so the rule went silent on the exact code it exists to report (#243).

use super::support::*;

const COOKIE_SOURCE_MISSING_SECURE: &str = r#"
import flask

def handler(request, response):
    v = request.args.get("v")
    response.set_cookie("sid", v)
    return response
"#;

/// A wrapper that *does* set the flag, called from the handler: the trigger is
/// an app-local function, not the framework's method.
const COOKIE_WRAPPER_SETS_FLAGS: &str = r#"
import flask

def set_cookie(response, name, value):
    response.set_cookie(name, value, secure=True, httponly=True)

def handler(request, response):
    v = request.args.get("v")
    set_cookie(response, "sid", v)
    return response
"#;

/// Same member call, no framework import: nothing proves the receiver is
/// Flask's, so the policy must not fire.
const COOKIE_NO_IMPORT: &str = r#"
def handler(response):
    response.set_cookie("sid", "v")
    return response
"#;

fn cookie_facts() -> FactTable {
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            rule: "policy_cookie_secure".into(),
            when_call: "set_cookie".into(),
            require: vec![PolicyRequirement::RequireNamedArgLiteral {
                name: "secure".into(),
                values: vec!["true".into()],
            }],
            scope: PolicyScope::Function,
            message: "cookie set without secure=True".into(),
            severity: "warning".into(),
            package: Some("flask".into()),
        },
        Provenance::Learned,
    ));
    facts
}

/// Scan the source so the policy sees the file's import table (the package
/// gate is inert without one, which is why `check_program` alone cannot
/// exercise it).
fn hits(src: &str) -> usize {
    let files = vec![("t.py".to_string(), src.to_string(), "py".to_string())];
    crate::scan::scan(
        &files,
        &crate::analysis::taint::config::TaintConfig::default(),
        &cookie_facts(),
    )
    .checker
    .len()
}

/// The issue's true positive: a Flask response whose cookie omits `secure=`.
#[test]
fn member_call_fires_when_the_package_is_imported() {
    assert_eq!(
        hits(COOKIE_SOURCE_MISSING_SECURE),
        1,
        "response.set_cookie(..) without secure= must fire under `import flask`"
    );
}

/// The issue's false positive: an app-local wrapper that sets both flags.
#[test]
fn local_function_with_the_same_name_stays_quiet() {
    assert_eq!(
        hits(COOKIE_WRAPPER_SETS_FLAGS),
        0,
        "a locally defined set_cookie must not satisfy a Flask trigger"
    );
}

/// Being in scope is not permission to fire on an unrelated receiver: the
/// import has to be there.
#[test]
fn member_call_without_the_import_stays_quiet() {
    assert_eq!(
        hits(COOKIE_NO_IMPORT),
        0,
        "a set_cookie member call in a file with no flask import must stay silent"
    );
}
