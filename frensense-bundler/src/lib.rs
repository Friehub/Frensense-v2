// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

// The bundler carries a body of pre-ratchet clippy lints (indexing,
// `eprintln!`, `unwrap`, exhaustive exported types).
// `.github/scripts/clippy-baseline.json` counts clippy diagnostics per crate
// and fails on any increase, so dropping this allow would raise the baseline by
// several hundred sites at once - the debt is paid down through the ratchet,
// not by turning it on in bulk here. Dead code is NOT in that set: it is
// checked, which is why `builder.rs` no longer keeps an unused table alive.
#![allow(clippy::all)]

//! Frensense bundler: builds `.frc` bundles from positive/negative corpus
//! pairs. The learning pipeline is: group families → scan both variants
//! through the engine's compiler → delta → replay gate → publish facts.

pub mod builder;
pub mod extract;
pub mod fact_extract;
pub mod format;
pub mod lint;
pub mod mine;
pub mod output;
mod parallel;
pub mod pipeline;
mod sanitizer_qualification;
pub mod verify;

pub use pipeline::{run_facts_pipeline, run_facts_pipeline_with_trust};
