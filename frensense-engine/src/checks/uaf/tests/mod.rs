// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for the free-then-use / double-free checker over the Steensgaard
//! points-to classes.
//!
//! `flow` covers the lifetime shapes; `provenance` covers how an allocation
//! is recognised in the first place.

fn c_facts() -> crate::analysis::taint::facts::FactTable {
    crate::analysis::taint::facts::seeded_tables(["c"]).1
}

mod flow;
mod provenance;
