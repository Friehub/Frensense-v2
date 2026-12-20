// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for the weak-hash, JWT-algorithm and learned-check rules.
//!
//! `selection` covers which call shapes the rules select; `dataflow` covers
//! composite-literal value flow through the full scan.

mod dataflow;
mod randomness;
mod selection;
