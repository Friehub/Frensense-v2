// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub

//! Cross-runtime route join probes.
//!
//! The join is the only check that reads two languages at once: the client
//! call comes from one file, the route it must reach from another. The twins
//! keep a matched request silent and report a request nobody serves, and a
//! frontend-only scan - where nothing serves anything - stays silent, and a
//! router mounted under a prefix the scan cannot see still answers its
//! prefixed paths.

use super::*;

fn unmatched(res: &ScanResult) -> Vec<crate::scan::LocatedChecker> {
    crate::checks::http_boundary::join(&res.http_boundary)
}

const PY_ROUTE: &str = r#"
@app.route("/api/users/<int:user_id>")
def get_user(user_id):
    return jsonify({"id": user_id})
"#;

#[test]
fn probe_http_boundary_01_matched_request_is_silent() {
    let client = r#"
export async function load() {
    const res = await fetch("/api/users/1");
    return res.json();
}
"#;
    let res = scan_files(&[
        ("api/users.py", PY_ROUTE, "py"),
        ("web/client.ts", client, "ts"),
    ]);
    assert!(
        unmatched(&res).is_empty(),
        "a request the Python route serves must stay silent: {:?}",
        unmatched(&res)
    );
}

#[test]
fn probe_http_boundary_02_unserved_request_is_reported() {
    let client = r#"
export async function load() {
    const res = await fetch("/api/orders/1");
    return res.json();
}
"#;
    let res = scan_files(&[
        ("api/users.py", PY_ROUTE, "py"),
        ("web/client.ts", client, "ts"),
    ]);
    let found = unmatched(&res);
    assert_eq!(found.len(), 1, "expected exactly one finding: {found:?}");
    assert!(
        found[0].finding.message.contains("/api/orders/1"),
        "the message names the request: {found:?}"
    );
    assert!(
        found[0].file.ends_with("client.ts") && found[0].line > 0,
        "the finding is pinned to the call site: {found:?}"
    );
}

#[test]
fn probe_http_boundary_03_frontend_only_scan_is_silent() {
    let client = r#"
export async function load() {
    const res = await fetch("/api/orders/1");
    return res.json();
}
"#;
    let res = scan_files(&[("web/client.ts", client, "ts")]);
    assert!(
        unmatched(&res).is_empty(),
        "nothing serves requests here, so there is no join: {:?}",
        unmatched(&res)
    );
}

#[test]
fn probe_http_boundary_04_nextjs_route_file_joins() {
    let route = r#"
export async function GET(request: Request) {
    return Response.json({ ok: true });
}
"#;
    let client = r#"
export async function load() {
    const res = await fetch("/api/orders/1");
    return res.json();
}
"#;
    let res = scan_files(&[
        ("web/app/api/orders/[id]/route.ts", route, "ts"),
        ("web/lib/client.ts", client, "ts"),
    ]);
    assert!(
        unmatched(&res).is_empty(),
        "the [id] route file serves /api/orders/:id: {:?}",
        unmatched(&res)
    );
}

#[test]
fn probe_http_boundary_06_mount_prefix_is_not_a_mismatch() {
    // A router mounted under a prefix the scanner cannot see (here
    // `include_router(..., prefix="/api/v1")` is never lowered as a route):
    // `/api/v1/users/1` is still served by the `/users/{user_id}` pattern.
    let route = r#"
@app.get("/users/{user_id}")
def get_user(user_id):
    return {"id": user_id}
"#;
    let client = r#"
export async function load() {
    const res = await fetch("/api/v1/users/1");
    return res.json();
}
"#;
    let res = scan_files(&[
        ("api/users.py", route, "py"),
        ("web/client.ts", client, "ts"),
    ]);
    assert!(
        unmatched(&res).is_empty(),
        "a mounted route accepts its prefixed path: {:?}",
        unmatched(&res)
    );
}

#[test]
fn probe_http_boundary_07_static_route_is_recorded() {
    // Routes without path parameters are served routes too.
    let route = r#"
@app.get("/api/health")
def health():
    return {"ok": True}
"#;
    let client = r#"
export async function load() {
    const res = await fetch("/api/health");
    return res.json();
}
"#;
    let res = scan_files(&[
        ("api/health.py", route, "py"),
        ("web/client.ts", client, "ts"),
    ]);
    assert!(
        unmatched(&res).is_empty(),
        "a static route is still a route: {:?}",
        unmatched(&res)
    );
}

#[test]
fn probe_http_boundary_05_method_mismatch_is_reported() {
    // `@app.route` accepts every method; a GET-only registration does not.
    let get_only = r#"
@app.get("/api/users/{user_id}")
def get_user(user_id):
    return {"id": user_id}
"#;
    let client = r#"
export async function create() {
    return axios.post("/api/users/1");
}
"#;
    let res = scan_files(&[
        ("api/users.py", get_only, "py"),
        ("web/client.ts", client, "ts"),
    ]);
    let found = unmatched(&res);
    assert_eq!(
        found.len(),
        1,
        "POST to a GET-only route is a contract break: {found:?}"
    );
}
