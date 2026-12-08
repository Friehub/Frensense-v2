// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Bundle payload types.
//!
//! A `.frc` bundle is two things: per-family advisory metadata
//! ([`BundlePattern`]) and the machine-consumable knowledge
//! (`learned_facts`, replay-verified sink/sanitizer facts the engine
//! merges into its fact table).

mod decode;
mod effective;
mod legacy;
mod payload;

pub use decode::load_bundle;
pub use payload::{
    BundlePattern, BundlePayload, BundlePayloadV10, BundlePayloadV11, BundlePayloadV5,
    BundlePayloadV6, BundlePayloadV8, BundlePayloadV9, EffectiveSanitizerScope, LoadedBundle,
    PolicyMeta, SanitizerArgScope, SanitizerScope, SinkBaseKindScope, SinkRoleScope,
};

#[cfg(test)]
#[path = "types/tests.rs"]
mod tests;
