// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Static sink/source tables shared by the JS and TS specs.

mod idor;
mod package_sinks;
mod session;
mod signatures;
mod sinks;
mod sources;

pub(super) use idor::JS_IDOR_SINKS;
pub(super) use package_sinks::JS_PACKAGE_SCOPED_SINKS;
pub(super) use session::JS_SESSION_ROOTS;
pub(super) use signatures::JS_SINK_SIGNATURES;
pub(super) use sinks::JS_SINK_NAMES;
pub(super) use sources::JS_SOURCE_PATTERNS;
