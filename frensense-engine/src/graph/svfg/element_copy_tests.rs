// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Element flow through container-copying calls (#107, #197).
//!
//! `map`, `filter` and `slice` return a NEW container, so the result has no
//! points-to location that carries the receiver's elements. A read of the
//! result must still see the element the receiver held.

use crate::analysis::taint::engine::BackwardVerdict;
use crate::probes::{assert_clean, assert_detected, scan_go, scan_py, scan_ts};

#[test]
fn filter_keeps_the_element_value() {
    let src = r#"
        export function test(req: any) {
            const arr = [req.body.payload].filter((x: any) => true);
            eval(arr[0]);
        }
    "#;
    assert_detected(&scan_ts(src), "filter_keeps_the_element_value", "eval");
}

#[test]
fn slice_keeps_the_element_value() {
    let src = r#"
        export function test(req: any) {
            const arr = [req.body.payload].slice(0);
            eval(arr[0]);
        }
    "#;
    assert_detected(&scan_ts(src), "slice_keeps_the_element_value", "eval");
}

#[test]
fn chained_transforms_keep_the_element_value() {
    let src = r#"
        export function test(req: any) {
            const arr = [req.body.payload].map((x: any) => x).filter((x: any) => true);
            eval(arr[0]);
        }
    "#;
    assert_detected(
        &scan_ts(src),
        "chained_transforms_keep_the_element_value",
        "eval",
    );
}

#[test]
fn map_callback_result_carries_the_element() {
    let src = r#"
        export function test(req: any) {
            const qs = [req.query.q].map((x: any) => "SELECT " + x);
            eval(qs[0]);
        }
    "#;
    assert_detected(
        &scan_ts(src),
        "map_callback_result_carries_the_element",
        "eval",
    );
}

#[test]
fn python_comprehension_element_is_carried() {
    let src = r#"
from flask import request

def h():
    q = request.args.get("q")
    qs = ["SELECT " + q for _ in range(2)]
    eval(qs[0])
"#;
    assert_detected(
        &scan_py(src),
        "python_comprehension_element_is_carried",
        "eval",
    );
}

#[test]
fn clean_receiver_stays_clean() {
    let src = r#"
        export function test() {
            const arr = ["safe"].map((x: any) => x);
            eval(arr[0]);
        }
    "#;
    let result = scan_ts(src);
    let vulnerable = result
        .located
        .iter()
        .any(|l| l.finding.verdict == BackwardVerdict::Vulnerable);
    assert!(!vulnerable, "a literal element must not become a finding");
}

/// Go's `append` is a builtin, not a method: the container is argument 0.
#[test]
fn go_append_carries_the_new_element() {
    let src = r#"
        package main

        import (
            "net/http"
            "os/exec"
        )

        func handler(w http.ResponseWriter, r *http.Request) {
            var a []string
            a = append(a, r.FormValue("c"))
            exec.Command("sh", "-c", a[0]).Run()
        }
    "#;
    assert_detected(
        &scan_go(src),
        "go_append_carries_the_new_element",
        "Command",
    );
}

#[test]
fn go_append_to_a_fresh_slice_keeps_the_container() {
    let src = r#"
        package main

        import (
            "net/http"
            "os/exec"
        )

        func handler(w http.ResponseWriter, r *http.Request) {
            a := []string{"safe"}
            b := append(a, r.FormValue("c"))
            exec.Command("sh", "-c", b[1]).Run()
        }
    "#;
    assert_detected(&scan_go(src), "go_append_to_a_fresh_slice", "Command");
}

#[test]
fn go_append_of_a_clean_value_stays_clean() {
    let src = r#"
        package main

        import "os/exec"

        func run() {
            var a []string
            a = append(a, "safe")
            exec.Command("sh", "-c", a[0]).Run()
        }
    "#;
    assert_clean(&scan_go(src), "go_append_clean_guard");
}
