// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Body of `mod route_param_name_tests` in `harness.rs`, kept beside it so the module stays readable.

use super::path_param_names;

#[test]
fn express_colon_parameters() {
    assert_eq!(path_param_names("/users/:id"), vec!["id"]);
    assert_eq!(
        path_param_names("/users/:userId/books/:bookId"),
        vec!["userId", "bookId"]
    );
    assert!(path_param_names("/users").is_empty());
}

#[test]
fn flask_converter_parameters() {
    assert_eq!(path_param_names("/users/<int:user_id>"), vec!["user_id"]);
    assert_eq!(path_param_names("/files/<path:name>"), vec!["name"]);
    assert_eq!(path_param_names("/x/<re(\"[0-9]+\"):id>"), vec!["id"]);
    assert_eq!(path_param_names("/x/<slug>"), vec!["slug"]);
}

#[test]
fn fastapi_braced_parameters() {
    assert_eq!(path_param_names("/items/{item_id}"), vec!["item_id"]);
    assert_eq!(path_param_names("/items/{id:int}"), vec!["id"]);
    assert!(path_param_names("/items/").is_empty());
}
