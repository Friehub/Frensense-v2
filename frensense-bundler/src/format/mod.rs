// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The `.frc` bundle: format envelope + payload types.
//!
//! The bundler owns the format end to end. The engine never sees bundle
//! bytes, it only consumes the decoded
//! [`LearnedFactEntry`](frensense_engine::analysis::taint::facts::LearnedFactEntry)
//! facts, which live in `frensense_engine::analysis::taint::facts`.

mod default_pack;
mod frc;
mod legacy;
mod types;

pub use default_pack::{
    default_bundle_bytes, default_pack, default_pack_blake3_hex, is_pack_memory_builtin,
};
pub use frc::{
    check_engine_compatibility, read_bundle, read_bundle_parts, write_bundle, write_bundle_pinned,
    write_bundle_pinned_with_trust, BundleHeader, BundleTrust, EngineRequirement, BUNDLE_MAGIC,
    BUNDLE_VERSION, MIN_SUPPORTED_VERSION,
};
pub use types::{
    load_bundle, BundlePattern, BundlePayload, BundlePayloadV10, BundlePayloadV11, BundlePayloadV5,
    BundlePayloadV6, BundlePayloadV8, BundlePayloadV9, EffectiveSanitizerScope, LoadedBundle,
    PolicyMeta, SanitizerArgScope, SanitizerScope, SinkBaseKindScope, SinkRoleScope,
};
