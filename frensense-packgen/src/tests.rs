// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;
use frensense_bundler::format::{default_bundle_bytes, default_pack};
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::{
    apply_language_entries, fact_table_from_entries, fact_table_from_entries_with,
    tables_from_exts, FactTable, LearnedFactEntry, Provenance,
};
use frensense_engine::checks::memory_summary::MemorySummaryRegistry;

mod asset_tests;
mod language_pack_tests;
mod propagator_tests;
mod provenance_tests;
