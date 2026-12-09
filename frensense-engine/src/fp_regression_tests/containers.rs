// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Container-shape regressions, split out of `fp_regression_tests.rs`.

use super::*;

/// A list built by literal appends answers a literal index with the value
/// stored *at that index*: the read at 2 is the literal, the read at 1 is the
/// tainted element. The wildcard store every `append` writes made both reads
/// see both values.
#[test]
fn list_index_read_resolves_the_value_at_that_index() {
    let src = r#"
from flask import request
import lxml.etree

def literal_index():
    p = request.args.get("p")
    lst = []
    lst.append("safe")
    lst.append(p)
    lst.append("more")
    root = lxml.etree.parse("x.xml")
    return root.xpath(lst[2])

def tainted_index():
    p = request.args.get("p")
    lst = []
    lst.append("safe")
    lst.append(p)
    lst.append("more")
    root = lxml.etree.parse("x.xml")
    return root.xpath(lst[1])
"#;
    let res = run("py", "list_index.py", src);
    let functions = || {
        res.findings
            .iter()
            .map(|f| (f.function.clone(), f.verdict.clone()))
            .collect::<Vec<_>>()
    };
    assert!(
        !res.findings
            .iter()
            .any(|f| f.function == "literal_index" && f.verdict == BackwardVerdict::Vulnerable),
        "the literal element at index 2 must stay clean: {:?}",
        functions()
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.function == "tainted_index" && f.verdict == BackwardVerdict::Vulnerable),
        "the value appended at index 1 must still reach the sink: {:?}",
        functions()
    );
}

/// `pop(0)` shifts every later element down, so the following read at 0 sees
/// the previously second element.
#[test]
fn list_pop_shifts_the_read_position() {
    let src = r#"
from flask import request
import lxml.etree

def h():
    p = request.args.get("p")
    lst = []
    lst.append("safe")
    lst.append(p)
    lst.append("more")
    lst.pop(0)
    root = lxml.etree.parse("x.xml")
    return root.xpath(lst[0])
"#;
    let res = run("py", "list_pop.py", src);
    assert!(
        vulnerable(&res, "xpath"),
        "pop must shift the read position"
    );
}

/// A list filled inside a loop has no single-pass shape, so its element reads
/// keep the wildcard model and stay conservative.
#[test]
fn list_filled_in_a_loop_keeps_the_wildcard_model() {
    let src = r#"
from flask import request
import lxml.etree

def h():
    lst = []
    for item in request.args.get("p"):
        lst.append(item)
    root = lxml.etree.parse("x.xml")
    return root.xpath(lst[0])
"#;
    let res = run("py", "list_loop.py", src);
    assert!(
        vulnerable(&res, "xpath"),
        "a loop-built list must keep every stored value reachable"
    );
}

/// The raw query string is request input, like `request.args`: reading it and
/// slicing the parameter out of it must reach the sink.
#[test]
fn raw_query_string_is_a_source() {
    let src = r#"
import lxml.etree

def h(request):
    query_string = request.query_string.decode("utf-8")
    loc = query_string.find("p=")
    param = query_string[loc + 2:]
    root = lxml.etree.parse("x.xml")
    return root.xpath(param)
"#;
    let res = run("py", "query_string.py", src);
    assert!(
        vulnerable(&res, "xpath"),
        "request.query_string carries attacker input: {:?}",
        res.findings
            .iter()
            .map(|f| (f.sink.clone(), f.verdict.clone()))
            .collect::<Vec<_>>()
    );
}
