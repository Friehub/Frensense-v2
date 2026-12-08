// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! `LearnedFactEntry`: the learned-fact tagged union persisted in `.frc`
//! bundles and applied into a [`super::table::FactTable`] (this module keeps only the
//! entry type and its `apply_with` lowering; the table itself lives in
//! `table.rs`).

use super::*;

mod apply;
mod batch;
mod identity;
mod types;
mod wire;

pub use types::LearnedFactEntry;

/// Build a [`FactTable`] from a list of learned bundle facts.
pub fn fact_table_from_entries(entries: &[LearnedFactEntry]) -> FactTable {
    fact_table_from_entries_with(entries, Provenance::Learned)
}

/// Build a [`FactTable`] from bundle entries under an explicit
/// [`Provenance`]: the embedded default pack seeds its entries as
/// [`Provenance::Spec`] (Phase 5.2), corpus bundle facts as Learned.
pub fn fact_table_from_entries_with(
    entries: &[LearnedFactEntry],
    provenance: Provenance,
) -> FactTable {
    batch::fact_table_from_entries_with(entries, provenance)
}
