// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for the CWE-401 allocation-lifetime (leak) checker.
//!
//! `leak_contracts` covers the allocation/ownership contracts a bundle can
//! teach; `leak_paths` covers the path-sensitive accounting that follows.

mod leak_contracts;
mod leak_paths;
