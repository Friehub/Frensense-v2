// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `mod.rs` to keep that module readable.

use super::*;

/// Is `field` an ownership field: a declared IDOR key, or the conventional
/// `*_id` / `*Id` / `*ID` owner suffix.
///
/// The suffix rule is a *shape* rule, named here rather than hidden: an ORM
/// schema names its foreign keys this way, and a name-only rule keeps the
/// check working on schemas the fact table has never seen.
pub(super) fn is_owner_field(field: &str, facts: &FactTable) -> bool {
    if facts.idor_keys.contains(field) {
        return true;
    }
    let stripped = field
        .strip_suffix("_id")
        .or_else(|| field.strip_suffix("Id"))
        .or_else(|| field.strip_suffix("ID"));
    // A bare `id` / `_id` names the object's own key, not its owner.
    stripped.is_some_and(|root| !root.is_empty() && root != "i" && root != "_")
}
