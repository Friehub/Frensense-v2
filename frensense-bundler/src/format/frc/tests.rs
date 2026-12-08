// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

/// Hand-write an envelope at a chosen version, bypassing the writer so
/// the *reader* is what is under test.
fn raw_envelope(header_bytes: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut bytes = (header_bytes.len() as u32).to_le_bytes().to_vec();
    bytes.extend_from_slice(header_bytes);
    bytes.extend_from_slice(payload);
    bytes
}

/// A v7 bundle records the fingerprint and the writing engine, and loads.
#[test]
fn v7_write_records_vocabulary_and_engine() {
    let bytes = write_bundle(&vec![1u32, 2, 3], 0).expect("write");
    let (header, payload) = read_bundle::<Vec<u32>>(&bytes).expect("v7 round-trips");
    assert_eq!(header.version, BUNDLE_VERSION);
    assert_eq!(
        header.vocabulary,
        Some(frensense_engine::analysis::taint::facts::FACT_VOCABULARY_FINGERPRINT)
    );
    assert_eq!(
        header.built_by_engine.as_deref(),
        Some(frensense_engine::VERSION)
    );
    assert_eq!(payload, vec![1, 2, 3]);
}

/// A v6 header (no vocabulary fields) still loads, marked legacy.
#[test]
fn v6_envelope_still_loads() {
    let payload = bincode::serialize(&vec![7u8]).expect("payload");
    let legacy = BundleHeaderV6 {
        magic: *BUNDLE_MAGIC,
        version: 6,
        pattern_count: 0,
        checksum: *blake3::hash(&payload).as_bytes(),
    };
    let header_bytes = bincode::serialize(&legacy).expect("header");
    let bytes = raw_envelope(&header_bytes, &payload);

    let (header, loaded) = read_bundle::<Vec<u8>>(&bytes).expect("v6 loads");
    assert_eq!(header.version, 6);
    assert!(header.is_legacy(), "v6 bundles predate the fingerprint");
    assert_eq!(header.vocabulary, None);
    assert_eq!(loaded, vec![7u8]);
}

/// The prefix peek agrees with the decoded header for every shape.
#[test]
fn version_prefix_matches_decoded_header() {
    for version in [6u32, BUNDLE_VERSION] {
        let header = if version == 6 {
            BundleHeader::legacy(3, [0; 32])
        } else {
            BundleHeader::current(3, [0; 32])
        };
        let bytes = bincode::serialize(&header).expect("serialize");
        let (magic, peeked) = peek_header_prefix(&bytes).expect("peek");
        assert_eq!(magic, *BUNDLE_MAGIC);
        assert_eq!(peeked, version, "byte offsets differ from bincode layout");
    }
}

/// A newer-than-known envelope is refused by version, before decoding.
#[test]
fn newer_bundle_version_rejected_with_clean_error() {
    let mut header = BundleHeader::current(0, [0; 32]);
    header.version = BUNDLE_VERSION + 1;
    let header_bytes = bincode::serialize(&header).expect("serialize");
    let bytes = raw_envelope(&header_bytes, &[]);

    let err = read_bundle_parts(&bytes).expect_err("newer version must fail");
    assert!(err.contains("Unsupported bundle version"), "{err}");
    assert!(err.contains(&BUNDLE_VERSION.to_string()), "{err}");
}

/// A too-old envelope is refused with a rebuild instruction rather than a
/// parse error.
#[test]
fn pre_min_supported_version_rejected() {
    let header = BundleHeader::legacy(0, [0; 32]);
    let mut bytes_header = bincode::serialize(&header).expect("serialize");
    // Rewrite the version field to 3 (prefix bytes 4..8).
    bytes_header[4..8].copy_from_slice(&3u32.to_le_bytes());
    let bytes = raw_envelope(&bytes_header, &[]);

    let err = read_bundle_parts(&bytes).expect_err("must fail");
    assert!(err.contains("no longer supported"), "{err}");
}

/// A bundle built for a different vocabulary is refused with both values
/// named - the check that makes corpus distribution safe.
#[test]
fn vocabulary_mismatch_rejected() {
    let mut header = BundleHeader::current(0, [0; 32]);
    header.vocabulary = Some(0xdead_beef_dead_beef);
    let checksum = blake3::hash(b"payload");
    header.checksum = *checksum.as_bytes();
    let header_bytes = bincode::serialize(&header).expect("serialize");
    let bytes = raw_envelope(&header_bytes, b"payload");

    let err = read_bundle_parts(&bytes).expect_err("must fail");
    assert!(err.contains("fact vocabulary"), "{err}");
    assert!(err.contains("rebuild the bundle"), "{err}");
}

/// An out-of-range engine requirement is refused with both sides named.
#[test]
fn engine_requirement_rejected_when_out_of_range() {
    let mut header = BundleHeader::current(0, [0; 32]);
    let checksum = blake3::hash(b"payload");
    header.checksum = *checksum.as_bytes();
    // A series far in the future.
    header.requires_engine = Some(EngineRequirement {
        min: [99, 0, 0],
        max_exclusive: None,
    });
    let header_bytes = bincode::serialize(&header).expect("serialize");
    let bytes = raw_envelope(&header_bytes, b"payload");

    let err = read_bundle_parts(&bytes).expect_err("must fail");
    assert!(err.contains("requires frensense >="), "{err}");
    assert!(err.contains(frensense_engine::VERSION), "{err}");
}

/// `write_bundle_pinned` stamps the range, and a bundle for this engine's
/// own series loads.
#[test]
fn pinned_bundle_for_current_series_loads() {
    let current =
        EngineRequirement::parse_triple(frensense_engine::VERSION).expect("engine version parses");
    let bytes =
        write_bundle_pinned(&vec![1u8], 0, EngineRequirement::same_series(current)).expect("write");
    let (header, _) = read_bundle::<Vec<u8>>(&bytes).expect("loads");
    assert!(header.requires_engine.is_some());
    assert!(header.requires_engine.expect("range").accepts(current));
}

/// Version parsing ignores pre-release and build suffixes.
#[test]
fn engine_version_parsing() {
    assert_eq!(
        EngineRequirement::parse_triple("0.8.0-beta"),
        Some([0, 8, 0])
    );
    assert_eq!(
        EngineRequirement::parse_triple("1.2.3+build"),
        Some([1, 2, 3])
    );
    assert_eq!(EngineRequirement::parse_triple("0.9"), Some([0, 9, 0]));
    assert_eq!(EngineRequirement::parse_triple("nonsense"), None);
}

/// The same-series range includes the current patch and excludes the next
/// minor.
#[test]
fn same_series_bounds() {
    let req = EngineRequirement::same_series([0, 8, 0]);
    assert!(req.accepts([0, 8, 0]));
    assert!(req.accepts([0, 8, 5]));
    assert!(!req.accepts([0, 7, 9]));
    assert!(!req.accepts([0, 9, 0]));
    assert_eq!(req.to_string(), ">=0.8.0,<0.9.0");
}
