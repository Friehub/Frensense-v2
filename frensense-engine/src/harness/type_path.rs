// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Parameter type annotations, normalized to the path that vocabulary matches.

/// Normalize a parameter type annotation to its path: strip references and
/// mutability (`&mut Foo`), keep the path before the generic arguments
/// (`web::Query<P>` → `web::Query`), drop whitespace.
pub(super) fn normalize_type_path(raw: &str) -> String {
    // The borrow marker is PRESERVED: framework request extractors are
    // consumed by value (`Path<P>`, `web::Query<Q>`, `Json<B>`), while a
    // borrowed type is the language's own value (`&Path` is `std::path::Path`).
    // Dropping `&` made them indistinguishable, so every helper taking
    // `&Path` was treated as an axum extractor and became a taint source.
    let borrowed = raw.trim_start().starts_with('&');
    let t = raw.trim();
    let t = t.trim_start_matches('&').trim();
    // Lifetime parameter: `&'a Path` -> `Path`.
    let t = t
        .strip_prefix('\'')
        .map_or(t, |rest| match rest.find(char::is_whitespace) {
            Some(i) => rest[i..].trim(),
            None => rest,
        });
    let t = t.trim_start_matches("mut").trim();
    let t = t.split('<').next().unwrap_or(t);
    let path: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    if borrowed {
        let mut owned = String::with_capacity(path.len() + 1);
        owned.push('&');
        owned.push_str(&path);
        owned
    } else {
        path
    }
}
