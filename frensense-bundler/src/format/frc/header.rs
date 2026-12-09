// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use std::fmt;

/// Envelope version. Bumped whenever the header or the payload gains a field
/// or a variant, because bincode is positional and cannot self-describe.
///
/// ## Bump rule
///
/// Adding *any* serialized field or enum variant to the header, the payload,
/// or the fact-entry vocabulary requires a bump here. The engine's
/// `FACT_VOCABULARY_FINGERPRINT` ratchet catches vocabulary movement; this
/// number catches layout movement. `docs/FORMATS.md` records both.
pub const BUNDLE_VERSION: u32 = 13;

pub const BUNDLE_MAGIC: &[u8; 4] = b"FRC1";

/// The oldest bundle version this reader can still decode. Older envelopes
/// are rejected with an actionable message rather than a parse error.
pub const MIN_SUPPORTED_VERSION: u32 = 4;

/// A semver-ish bound on the engine a bundle may be loaded by.
///
/// Expressed as `[major, minor, patch]` triples rather than parsed semver
/// strings, because this type is on the wire: fixed-width arrays bincode
/// encodes without allocation, and there is no string to parse (or to get
/// wrong) at load time. Pre-release/build metadata is deliberately ignored -
/// `0.9.0-beta` and `0.9.0` are the same series for compatibility purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EngineRequirement {
    /// Inclusive lower bound on the engine version.
    pub min: [u32; 3],
    /// Exclusive upper bound. `None` = unbounded above.
    pub max_exclusive: Option<[u32; 3]>,
}

impl EngineRequirement {
    /// The requirement satisfied by every engine in the same minor series as
    /// `version`: `[major, minor, 0] <= v < [major, minor + 1, 0]`.
    ///
    /// A minor bump in 0.x may add fact variants, which invalidates bundles;
    /// a patch bump may not. So "same series" is the conservative default a
    /// corpus author reaches for.
    #[must_use]
    pub fn same_series(version: [u32; 3]) -> Self {
        Self {
            min: [version[0], version[1], 0],
            max_exclusive: Some([version[0], version[1] + 1, 0]),
        }
    }

    /// Whether an engine version satisfies this bound.
    #[must_use]
    pub fn accepts(&self, engine: [u32; 3]) -> bool {
        let above_min = engine >= self.min;
        let below_max = self.max_exclusive.is_none_or(|max| engine < max);
        above_min && below_max
    }

    /// Parse `major.minor.patch`, ignoring any `-pre` / `+build` suffix.
    /// Returns `None` when the string is not a version, so a caller can fall
    /// back to the strict vocabulary check rather than guessing.
    #[must_use]
    pub fn parse_triple(version: &str) -> Option<[u32; 3]> {
        let numeric = version.split(['-', '+']).next().unwrap_or(version);
        let mut parts = numeric.split('.');
        let next = |parts: &mut core::str::Split<'_, char>| parts.next()?.parse::<u32>().ok();
        let major = next(&mut parts)?;
        let minor = next(&mut parts)?;
        let patch = next(&mut parts).unwrap_or(0);
        Some([major, minor, patch])
    }
}

impl fmt::Display for EngineRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, ">={}.{}.0", self.min[0], self.min[1])?;
        if let Some(max) = self.max_exclusive {
            write!(f, ",<{}.{}.0", max[0], max[1])?;
        }
        Ok(())
    }
}

/// The `.frc` envelope header.
///
/// Fields 0..4 are the version-6 layout and are unchanged; the trailing three
/// are version 7. The reader branches on `version` before decoding so
/// that a v6 header is never handed to the v7 shape.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BundleHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub pattern_count: u32,
    pub checksum: [u8; 32],
    /// Fact-vocabulary fingerprint of the engine that wrote this bundle.
    /// `None` on a v6 (pre-Phase-6) bundle.
    #[serde(default)]
    pub vocabulary: Option<u64>,
    /// Coarse engine range this bundle targets. Optional: the vocabulary
    /// fingerprint is the strict check; this is policy for corpus authors.
    #[serde(default)]
    pub requires_engine: Option<EngineRequirement>,
    /// Engine version string at write time. Diagnostics only.
    #[serde(default)]
    pub built_by_engine: Option<String>,
    /// Where this bundle came from and what it may ship (v8+).
    #[serde(default)]
    pub trust: BundleTrust,
}

/// Where a bundle came from, and therefore which fact kinds it may ship.
///
/// - [`Certified`](Self::Certified): first-party, replay-gated; may ship
///   sanitizers and Stable policies.
/// - [`Community`](Self::Community): third-party; may ship sanitizers only
///   when they are class-scoped and name-scoped, and policies only at the
///   Hygiene tier.
/// - [`Custom`](Self::Custom): locally assembled or remotely fetched; may
///   only add sinks, sources and policies, never sanitizers.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BundleTrust {
    /// First-party, replay-gated corpus bundle.
    Certified,
    /// Third-party community bundle.
    #[default]
    Community,
    /// Locally assembled or remotely fetched bundle.
    Custom,
}

impl BundleTrust {
    /// Does this tier permit shipping sanitizer facts at all?
    #[must_use]
    pub fn may_ship_sanitizers(self) -> bool {
        !matches!(self, Self::Custom)
    }

    /// May a sanitizer of this scope ship under this tier?
    #[must_use]
    pub fn may_ship_sanitizer(self, classes: &[String], package: Option<&str>) -> bool {
        match self {
            Self::Certified => true,
            // Community: class-scoped and name-scoped (package/receiver).
            Self::Community => !classes.is_empty() && package.is_some(),
            Self::Custom => false,
        }
    }

    /// May a policy of this tier ship at `tier`? Only certified bundles may
    /// publish default-on Stable policies; the others are capped at Hygiene.
    #[must_use]
    pub fn may_ship_policy_tier(self, tier: &str) -> bool {
        match self {
            Self::Certified => true,
            Self::Community | Self::Custom => tier.eq_ignore_ascii_case("hygiene"),
        }
    }
}

/// The v7 header, kept so v7 bundles keep loading after the v8 trust field
/// widened the shape. Do not use for new writes.
///
/// The fields exist to consume the v7 wire layout: the loader reads the shape
/// and hands the envelope to the current header, so they are deliberately
/// unread here rather than removed (dropping one would move every later byte
/// of a v7 bundle).
#[derive(serde::Serialize, serde::Deserialize)]
#[allow(dead_code)]
pub(super) struct BundleHeaderV7 {
    pub(super) magic: [u8; 4],
    pub(super) version: u32,
    pub(super) pattern_count: u32,
    pub(super) checksum: [u8; 32],
    pub(super) vocabulary: Option<u64>,
    pub(super) requires_engine: Option<EngineRequirement>,
    pub(super) built_by_engine: Option<String>,
}

/// The v6 header, kept only so old bundles keep loading. Do not use for new
/// writes.
///
/// `Serialize` is derived (not just `Deserialize`) so a test can fabricate a
/// genuine pre-v7 envelope: hand-writing the four-field bytes is how we
/// exercise the version branch without depending on a real v6 corpus file.
///
/// Like [`BundleHeaderV7`], the fields exist to consume the v6 wire layout.
#[derive(serde::Serialize, serde::Deserialize)]
#[allow(dead_code)]
pub(crate) struct BundleHeaderV6 {
    pub(super) magic: [u8; 4],
    pub(super) version: u32,
    pub(super) pattern_count: u32,
    pub(super) checksum: [u8; 32],
}

impl BundleHeader {
    /// Header for a v8 write, recording the current vocabulary fingerprint,
    /// the engine that built it, and the certified trust tier.
    #[must_use]
    pub fn current(pattern_count: u32, checksum: [u8; 32]) -> Self {
        Self {
            magic: *BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            pattern_count,
            checksum,
            vocabulary: Some(frensense_engine::analysis::taint::facts::FACT_VOCABULARY_FINGERPRINT),
            requires_engine: None,
            built_by_engine: Some(frensense_engine::VERSION.to_string()),
            trust: BundleTrust::Certified,
        }
    }

    /// A v6-shaped header, for tests and for round-tripping an existing
    /// bundle's metadata through a rewrite.
    #[must_use]
    pub fn legacy(pattern_count: u32, checksum: [u8; 32]) -> Self {
        Self {
            magic: *BUNDLE_MAGIC,
            version: 6,
            pattern_count,
            checksum,
            vocabulary: None,
            requires_engine: None,
            built_by_engine: None,
            trust: BundleTrust::Community,
        }
    }

    /// Whether this header predates the vocabulary fingerprint. Such a bundle
    /// loads (nothing to compare) but is not pinned to an engine.
    #[must_use]
    pub fn is_legacy(&self) -> bool {
        self.vocabulary.is_none()
    }
}

/// Enforce the header's engine compatibility claims against this binary.
///
/// The vocabulary fingerprint is the strict check: it is derived from the
/// serialized fact vocabulary itself, so it moves exactly when a bundle's
/// bytes would stop decoding. The engine range is a coarser, author-declared
/// policy bound on top of it.
///
/// # Errors
/// Returns a message naming both sides whenever the bundle cannot be loaded
/// by this engine.
pub fn check_engine_compatibility(header: &BundleHeader) -> Result<(), String> {
    let engine_version = frensense_engine::VERSION;
    let engine_triple = EngineRequirement::parse_triple(engine_version);

    if let Some(required) = header.requires_engine {
        match engine_triple {
            Some(triple) if required.accepts(triple) => {}
            Some(triple) => {
                return Err(format!(
                    "Bundle requires frensense {required} but this engine is \
                     {engine_version} ({}.{}.{}). Rebuild the bundle with a \
                     matching engine, or upgrade.",
                    triple[0], triple[1], triple[2]
                ));
            }
            None => {
                return Err(format!(
                    "Bundle declares an engine requirement ({required}) but this \
                     engine's version {engine_version} is not a parseable version; \
                     refusing rather than guessing"
                ));
            }
        }
    }

    // `built_by_engine` is diagnostics only: a bundle written by an older
    // patch of the same series carries the same vocabulary fingerprint and is
    // perfectly loadable, so nothing is checked against it here.
    if let Some(recorded) = header.vocabulary {
        let current = frensense_engine::analysis::taint::facts::FACT_VOCABULARY_FINGERPRINT;
        if recorded != current {
            return Err(format!(
                "Bundle was built for fact vocabulary {recorded:#018x} but this \
                 engine speaks {current:#018x}. The engine's fact vocabulary has \
                 changed since it was written; rebuild the bundle with this engine \
                 (`frensense bundle <corpus> <out>.frc`)."
            ));
        }
    }

    Ok(())
}
