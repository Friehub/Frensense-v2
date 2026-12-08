// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! # FRC - Frensense Reference Corpus Bundle Format
//!
//! A pre-compiled binary format that embeds corpus fingerprints.
//! This crate handles the `.frc` file envelope (header, versioning, checksum)
//! while remaining generic over the payload data structure.
//!
//! ## Compatibility (Phase 6)
//!
//! A bundle outlives the binary that built it, and it stores `LearnedFactEntry`
//! and `HintKind` values by *variant position*. So a bundle is only decodable
//! by an engine that speaks the same vocabulary, and the envelope now says so
//! explicitly instead of leaving the reader to discover it as a serde error:
//!
//! * [`BundleHeader::vocabulary`] - the
//!   [`fact_vocabulary_fingerprint`](frensense_engine::analysis::taint::facts::fact_vocabulary_fingerprint)
//!   of the engine that wrote it. Checked strictly on load: a mismatch is
//!   refused with both values named.
//! * [`BundleHeader::requires_engine`] - an optional coarse range, for
//!   corpus authors who want a policy bound ("this pack targets 0.9") on top
//!   of the strict vocabulary check.
//! * [`BundleHeader::built_by_engine`] - diagnostics only.
//!
//! Version 6 bundles carry none of this and still load: the fingerprint field
//! is absent, so there is nothing to compare, and the reader treats them as
//! pre-Phase-6 (see [`BundleHeader::is_legacy`]). `docs/FORMATS.md` carries
//! the table of every artifact and its bump rule.

#![allow(clippy::module_name_repetitions)]

mod header;
mod io;

pub use header::{
    check_engine_compatibility, BundleHeader, BundleTrust, EngineRequirement, BUNDLE_MAGIC,
    BUNDLE_VERSION, MIN_SUPPORTED_VERSION,
};
pub use io::{
    read_bundle, read_bundle_parts, write_bundle, write_bundle_pinned,
    write_bundle_pinned_with_trust,
};

#[cfg(test)]
pub(super) use header::BundleHeaderV6;
#[cfg(test)]
pub(super) use io::peek_header_prefix;
#[cfg(test)]
pub(crate) use io::write_legacy_envelope;

#[cfg(test)]
#[path = "frc/tests.rs"]
mod tests;
