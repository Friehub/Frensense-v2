// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

/// Trusted session-store roots for JS/TS web apps: values derived from a
/// session accessor's return (`security.authenticatedUsers.get(token)`) are
/// server-issued, not attacker-controlled. Declared here as language/framework
/// vocabulary so no seed sidecar is needed.
pub(crate) static JS_SESSION_ROOTS: &[&str] = &["authenticatedUsers"];
