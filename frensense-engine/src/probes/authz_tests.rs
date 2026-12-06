// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub

//! Object-level authorization probes (OWASP A01 / CWE-639).
//!
//! These are the twins the rule card requires: a request-keyed load with no
//! ownership proof, the same load behind a principal guard, the same load
//! scoped by the principal in the query, the "check present but enforces the
//! wrong principal" shape, and a look-alike whose key is not request data.

use super::*;

/// Rule ids the checker produced for a scan.
fn rules(res: &ScanResult) -> Vec<&str> {
    res.checker.iter().map(|f| f.rule.as_str()).collect()
}

#[test]
fn probe_authz_01_request_keyed_load_has_no_owner_proof() {
    let src = r#"
        declare const db: any;
        export function handler(req: any, res: any) {
            const doc = db.findOne({ _id: req.params.id });
            res.json(doc);
        }
    "#;
    let res = scan_ts(src);
    assert!(
        rules(&res).contains(&crate::checks::authz::UNPROVEN),
        "expected an unproven object-level access, got {:?}",
        rules(&res)
    );
}

#[test]
fn probe_authz_02_principal_guard_is_a_proof() {
    let src = r#"
        declare const db: any;
        export function handler(req: any, res: any) {
            const doc = db.findOne({ _id: req.params.id });
            if (doc.userId !== req.user.id) return res.sendStatus(403);
            res.json(doc);
        }
    "#;
    let res = scan_ts(src);
    assert!(
        !rules(&res).contains(&crate::checks::authz::UNPROVEN),
        "the principal guard proves ownership, got {:?}",
        rules(&res)
    );
}

#[test]
fn probe_authz_03_guard_against_request_data_is_contradicted() {
    let src = r#"
        declare const db: any;
        export function handler(req: any, res: any) {
            const doc = db.findOne({ _id: req.params.id });
            if (doc.userId !== req.params.userId) return res.sendStatus(403);
            res.json(doc);
        }
    "#;
    let res = scan_ts(src);
    assert!(
        rules(&res).contains(&crate::checks::authz::CONTRADICTED),
        "a check against request data is the contradiction, got {:?}",
        rules(&res)
    );
    assert!(
        !rules(&res).contains(&crate::checks::authz::UNPROVEN),
        "a present-but-wrong check is reported as contradicted, not unproven, got {:?}",
        rules(&res)
    );
}

#[test]
fn probe_authz_04_query_scoped_to_the_principal_is_a_proof() {
    let src = r#"
        declare const db: any;
        export function handler(req: any, res: any) {
            const doc = db.findOne({ _id: req.params.id, userId: req.user.id });
            res.json(doc);
        }
    "#;
    let res = scan_ts(src);
    assert!(
        !rules(&res).contains(&crate::checks::authz::UNPROVEN),
        "an owner-scoped query needs no guard, got {:?}",
        rules(&res)
    );
}

#[test]
fn probe_authz_05_non_request_key_is_not_an_access_control_claim() {
    let src = r#"
        declare const db: any;
        export function handler(req: any, res: any) {
            const doc = db.findOne({ _id: "singleton-config" });
            res.json(doc);
        }
    "#;
    let res = scan_ts(src);
    assert!(
        rules(&res).is_empty(),
        "a load whose key is not request data raises no authorization claim, got {:?}",
        rules(&res)
    );
}

#[test]
fn probe_authz_06_python_orm_finder_has_no_owner_proof() {
    let src = r#"
def handler(request):
    doc = User.objects.filter(id=request.args["id"])
    return JsonResponse(doc)
"#;
    let res = scan_py(src);
    assert!(
        rules(&res).contains(&crate::checks::authz::UNPROVEN),
        "expected an unproven Django ORM load, got {:?}",
        rules(&res)
    );
}

#[test]
fn probe_authz_07_python_principal_guard_is_a_proof() {
    let src = r#"
def handler(request):
    doc = User.objects.filter(id=request.args["id"])
    if doc.owner_id != request.user.id:
        return HttpResponseForbidden()
    return JsonResponse(doc)
"#;
    let res = scan_py(src);
    assert!(
        !rules(&res).contains(&crate::checks::authz::UNPROVEN),
        "the principal guard proves ownership, got {:?}",
        rules(&res)
    );
}

#[test]
fn probe_authz_08_rust_orm_finder_has_no_owner_proof() {
    let src = r#"
fn handler(req: Request, db: Db) {
    let record = db.find_by_id(req.query("id"));
    send(record);
}
"#;
    let res = scan_rust(src);
    assert!(
        rules(&res).contains(&crate::checks::authz::UNPROVEN),
        "expected an unproven ORM finder, got {:?}",
        rules(&res)
    );
}

#[test]
fn probe_authz_09_go_gorm_finder_has_no_owner_proof() {
    let src = r#"
func handler(c *gin.Context, db *gorm.DB) {
    var u User
    db.First(&u, c.Query("id"))
    c.JSON(200, u)
}
"#;
    let res = scan_go(src);
    assert!(
        rules(&res).contains(&crate::checks::authz::UNPROVEN),
        "expected an unproven GORM load, got {:?}",
        rules(&res)
    );
}
