// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Test suites for the extraction pipeline, one module per concern.

/// The names every suite uses: the engine surface, the temp-file fixture and
/// everything this module re-exports.
pub(super) mod prelude {
    pub(super) use super::super::*;
    pub(super) use frensense_engine::analysis::taint::config::TaintConfig;
    pub(super) use frensense_engine::analysis::taint::engine::BackwardVerdict;
    pub(super) use frensense_engine::analysis::taint::facts::{
        tables_from_exts_with_pack, FactTable, LearnedFactEntry, PolicyFact, PolicyRequirement,
        PolicyScope,
    };
    pub(super) use frensense_engine::scan;
    pub(super) use std::fs;
    pub(super) use tempfile::TempDir;
}

mod build_contract_tests;
mod compound_ext_tests;
mod downstream_echo_tests;
mod grouping_tests;
mod idor_gate_tests;
mod joint_trial_tests;
mod language_group_tests;
mod metadata_tests;
mod policy_proposal_tests;
mod policy_teaching_tests;
mod scoped_candidate_install_tests;
mod scoped_sink_candidate_install_tests;
mod sink_role_tests;
mod sink_slot_tests;
mod slot_regression_tests;
mod source_tests;
mod weak_crypto_language_tests;
mod weak_crypto_proposal_tests;
