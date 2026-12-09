// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub

//! Route-declared path parameters as sources.
//!
//! A handler's path parameter is attacker-controlled even when the author
//! never names a request object: the router fills it from the URL. Before
//! this, `def get_user(user_id)` on `@app.route("/users/<int:user_id>")` had
//! no taint root at all, so the classic path-parameter injection was silent.
//!
//! The twins: the same body, once with the parameter declared in the route
//! (vulnerable) and once with a parameter the route does not declare (clean).

use super::*;

#[test]
fn probe_route_param_01_flask_path_parameter_is_a_source() {
    let src = r#"
@app.route("/users/<int:user_id>")
def get_user(user_id):
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    return jsonify(rows)
"#;
    let res = scan_py(src);
    assert_detected(&res, "flask path parameter", "execute");
}

#[test]
fn probe_route_param_02_express_path_parameter_is_a_source() {
    let src = r#"
const app = express();
app.get("/users/:id", (req, res) => {
    const id = req.params.id;
    db.query("SELECT * FROM users WHERE id = " + id);
    res.json({});
});
"#;
    let res = scan_ts(src);
    assert_detected(&res, "express path parameter", "query");
}

#[test]
fn probe_route_param_03_undeclared_parameter_stays_clean() {
    // `limit` is not in the route, and its name is not a request vocabulary
    // word: the handler is not handed attacker input here.
    let src = r#"
@app.route("/users")
def list_users(limit):
    cursor.execute("SELECT * FROM users LIMIT " + limit)
    return jsonify(rows)
"#;
    let res = scan_py(src);
    assert_clean(&res, "undeclared parameter");
}

#[test]
fn probe_route_param_04_fastapi_braces_declare_the_parameter() {
    let src = r#"
@app.get("/items/{item_id}")
def read_item(item_id: str):
    cursor.execute("SELECT * FROM items WHERE id = " + item_id)
    return {"ok": True}
"#;
    let res = scan_py(src);
    assert_detected(&res, "fastapi path parameter", "execute");
}

#[test]
fn probe_route_param_05_nestjs_decorator_declares_the_parameter() {
    let src = r#"
@Controller("users")
export class UsersController {
    @Get(":id")
    findOne(@Param("id") id: string) {
        db.query("SELECT * FROM users WHERE id = " + id);
    }
}
"#;
    let res = scan_ts(src);
    assert_detected(&res, "nestjs path parameter", "query");
}
