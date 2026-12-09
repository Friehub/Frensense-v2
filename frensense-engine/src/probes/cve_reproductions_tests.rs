// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub

//! Frontier 5: Concrete Historic CVE Minimal Reproductions.

use super::*;

#[test]
fn probe_cve_01_lodash_prototype_pollution() {
    let src = r#"
        const _ = require("lodash");

        export function test(req: any) {
            const obj = {};
            _.set(obj, req.body.path, req.body.value);
        }
    "#;
    assert_detected(&scan_ts(src), "cve_01_lodash_prototype_pollution", "set");
}

#[test]
fn probe_cve_01b_set_prototype_of_only_pollutes_through_the_prototype() {
    // `Object.setPrototypeOf(target, proto)`: re-parenting an object with a
    // framework-owned prototype (what Express does to every request) is not
    // pollution. Only the prototype argument is attacker-controlled.
    let framework = r#"
        export function handle(req: any, res: any) {
            Object.setPrototypeOf(req, this.request);
            Object.setPrototypeOf(res, this.response);
        }
    "#;
    assert_clean(&scan_ts(framework), "setPrototypeOf(framework object)");

    let polluted = r#"
        export function handle(req: any) {
            Object.setPrototypeOf({}, req.body.proto);
        }
    "#;
    assert_detected(
        &scan_ts(polluted),
        "setPrototypeOf(tainted proto)",
        "setPrototypeOf",
    );
}

#[test]
fn probe_cve_01c_a_request_member_outside_the_input_surface_is_not_input() {
    // Express copies `req.app` onto the request's prototype chain for every
    // request. The application object is framework state, not caller input:
    // only the members the vocabulary names (`req.body`, `req.query`, ...)
    // carry data, so re-parenting with `req.app.request` is not pollution.
    let framework = r#"
        export function handle(req: any, res: any) {
            const orig = req.app;
            Object.setPrototypeOf(req, orig.request);
            Object.setPrototypeOf(res, orig.response);
        }
    "#;
    assert_clean(&scan_ts(framework), "setPrototypeOf(req.app.request)");

    let nested = r#"
        export function handle(req: any) {
            Object.setPrototypeOf({}, req.body.proto);
        }
    "#;
    assert_detected(&scan_ts(nested), "req.body.proto", "setPrototypeOf");
}

#[test]
fn probe_go_redirect_arms_the_target_not_the_writer() {
    // `http.Redirect(w, r, url, code)`: the ResponseWriter is the output, the
    // URL is the target. Armed on every argument, gin's own renderer and its
    // trailing-slash handler read as open redirects.
    let writer = r#"
package pages

import "net/http"

func write(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/login", http.StatusFound)
}
"#;
    assert_clean(&scan_go(writer), "Redirect(writer, ...)");

    let target = r#"
package pages

import "net/http"

func write(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
}
"#;
    assert_detected(&scan_go(target), "Redirect(target)", "Redirect");
}

#[test]
fn probe_c_argv_is_the_invocation_not_remote_input() {
    // A command line is chosen by whoever runs the program: `argv` reaching
    // `fopen` is a CLI tool doing its job. The channels the program does not
    // control stay sources.
    let cli = r#"
#include <stdio.h>
int dump(const char *path);
int main(int argc, char **argv)
{
const char *path = argv[1];
return dump(path);
}
"#;
    assert_clean(&scan_c(cli), "argv[1] to fopen");

    let env = r#"
#include <stdio.h>
#include <stdlib.h>
int main(void)
{
const char *p = getenv("DUMP_PATH");
FILE *f = fopen(p, "r");
return f == 0;
}
"#;
    assert_detected(&scan_c(env), "getenv to fopen", "fopen");
}

#[test]
fn probe_cve_02_axios_ssrf() {
    let src = r#"
        const axios = require("axios");

        export function test(req: any) {
            const targetUrl = req.body.url;
            axios.get(targetUrl);
        }
    "#;
    assert_detected(&scan_ts(src), "cve_02_axios_ssrf", "get");
}

#[test]
fn probe_cve_03_zip_slip_path_traversal() {
    let src = r#"
        const fs = require("fs");
        const path = require("path");

        export function extractEntry(req: any) {
            const destPath = path.join("/var/data", req.body.filename);
            fs.writeFile(destPath, "content");
        }
    "#;
    assert_detected(&scan_ts(src), "cve_03_zip_slip_path_traversal", "writeFile");
}

#[test]
fn probe_cve_04_user_regexp_injection() {
    let src = r#"
        export function test(req: any) {
            const regex = new RegExp(req.body.pattern);
            eval(regex.source);
        }
    "#;
    assert_detected(&scan_ts(src), "cve_04_user_regexp_injection", "eval");
}

#[test]
fn probe_cve_2025_27152_axios_instance_alias_ssrf() {
    // CVE-2025-27152 (mre01): `const client = axios.create(...)` then
    // `client.get(tainted)` must fire SSRF. The receiver resolves through
    // its own source name (`client`), which collides with a declared client
    // root and used to short-circuit before the factory fallback recovered
    // `axios` - the verb sink then stayed suppressed (instance-alias false
    // negative: positive silent, negative vacuous, family cannot separate).
    let src = r#"
        import axios from "axios";

        const client = axios.create({ baseURL: "http://directory.internal/api/v1/" });

        export function getUser(req: any) {
            return client.get(String(req.params.id));
        }
    "#;
    assert_detected(&scan_ts(src), "mre01_ssrf_instance_alias", "get");

    // Precision pair: an instance NOT built from a client factory must not
    // arm the verb sink just because its variable name collides with a
    // declared client root.
    let clean = r#"
        export function getUser(req: any) {
            const client = makeThing();
            return client.get(String(req.params.id));
        }
    "#;
    assert_clean(&scan_ts(clean), "mre01_non_factory_instance_not_ssrf");
}
