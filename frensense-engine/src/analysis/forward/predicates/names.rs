// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `predicates.rs` to keep that module readable.

use super::*;

/// The entry-only names this function must NOT treat as sources (empty for
/// the entry point itself and for languages with no such rule).
pub(super) fn entry_only_names_withheld_for(ir: &FunctionIR) -> &'static [&'static str] {
    for (lang, names, entry) in ENTRY_ONLY_PARAMS {
        if ir.language == *lang {
            let base = ir.name.rsplit("::").next().unwrap_or(&ir.name);
            return if base == *entry { &[] } else { names };
        }
    }
    &[]
}
