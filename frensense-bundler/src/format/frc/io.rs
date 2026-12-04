// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::header::{
    check_engine_compatibility, BundleHeader, BundleHeaderV6, BundleHeaderV7, BundleTrust,
    EngineRequirement, BUNDLE_MAGIC, BUNDLE_VERSION, MIN_SUPPORTED_VERSION,
};

/// Serialize a payload into the .frc binary format, recording the current
/// engine's fact-vocabulary fingerprint.
///
/// Use [`write_bundle_pinned`] when the bundle should also carry a coarse
/// engine range for distribution.
///
/// # Errors
///
/// Returns the serializer's message when the payload cannot be encoded.
pub fn write_bundle<T: serde::Serialize>(
    payload: &T,
    pattern_count: u32,
) -> Result<Vec<u8>, String> {
    write_bundle_with_header(payload, BundleHeader::current(pattern_count, [0; 32]))
}

/// Like [`write_bundle`], but stamps an engine range so a consumer can refuse
/// the bundle before decoding it. This is what corpus-repo publishing should
/// use: the range names the engine the families were replay-gated against.
///
/// # Errors
///
/// Returns the serializer's message when the payload cannot be encoded.
pub fn write_bundle_pinned<T: serde::Serialize>(
    payload: &T,
    pattern_count: u32,
    requires_engine: EngineRequirement,
) -> Result<Vec<u8>, String> {
    write_bundle_pinned_with_trust(
        payload,
        pattern_count,
        requires_engine,
        BundleTrust::Certified,
    )
}

/// [`write_bundle_pinned`] with an explicit trust tier. A `Community` bundle
/// is subject to the loader's tier rules (class- and name-scoped sanitizers,
/// policies capped at Hygiene).
///
/// # Errors
///
/// Returns the serializer's message when the payload cannot be encoded.
pub fn write_bundle_pinned_with_trust<T: serde::Serialize>(
    payload: &T,
    pattern_count: u32,
    requires_engine: EngineRequirement,
    trust: BundleTrust,
) -> Result<Vec<u8>, String> {
    let mut header = BundleHeader::current(pattern_count, [0; 32]);
    header.requires_engine = Some(requires_engine);
    header.trust = trust;
    write_bundle_with_header(payload, header)
}

fn write_bundle_with_header<T: serde::Serialize>(
    payload: &T,
    mut header: BundleHeader,
) -> Result<Vec<u8>, String> {
    let data = bincode::serialize(payload).map_err(|e| e.to_string())?;
    let checksum = blake3::hash(&data);
    header.checksum = *checksum.as_bytes();

    let mut output = Vec::new();
    let header_bytes = bincode::serialize(&header).map_err(|e| e.to_string())?;

    // Write header length as 4-byte LE
    output.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    output.extend_from_slice(&header_bytes);
    output.extend_from_slice(&data);

    Ok(output)
}

/// Hand-write an envelope in the *pre-v7* header shape.
///
/// Test-only, for exercising the reader's version branching against a header
/// that really is 4 fields wide - patching the version inside a v7 header
/// would leave the extra fields on the wire and prove nothing.
#[cfg(test)]
pub(crate) fn write_legacy_envelope(version: u32, payload: &[u8]) -> Vec<u8> {
    let header = BundleHeaderV6 {
        magic: *BUNDLE_MAGIC,
        version,
        pattern_count: 0,
        checksum: *blake3::hash(payload).as_bytes(),
    };
    let header_bytes = bincode::serialize(&header).expect("legacy header serializes");
    let mut bytes = (header_bytes.len() as u32).to_le_bytes().to_vec();
    bytes.extend_from_slice(&header_bytes);
    bytes.extend_from_slice(payload);
    bytes
}

/// Split the `.frc` envelope: verify magic, gate the version against
/// [`BUNDLE_VERSION`], verify the checksum, and return the header with the
/// payload bytes (not yet deserialized).
///
/// Compatibility is checked here, before any payload decode, so a bundle that
/// cannot be understood is refused with a message naming both sides rather
/// than surfacing as a serde error halfway through a scan.
///
/// The version gate rejects *newer* bundles with a clean error; which
/// payload shape the bytes hold is the caller's decision (see the
/// version-branched load in `format::load_bundle`).
///
/// # Errors
///
/// Returns a message when `bytes` is too short to hold the header length, or
/// when the bytes end before the header it announces does. Which *version* the
/// header names is not checked here: the caller branches on it.
pub fn read_bundle_parts(bytes: &[u8]) -> Result<(BundleHeader, &[u8]), String> {
    if bytes.len() < 4 {
        return Err("Bundle too small (missing header length)".to_string());
    }

    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&bytes[0..4]);
    let header_len = u32::from_le_bytes(len_bytes) as usize;

    if bytes.len() < 4 + header_len {
        return Err("Bundle truncated (header incomplete)".to_string());
    }

    let header_data = &bytes[4..4 + header_len];

    // Peek magic + version without committing to a header shape: they are the
    // first two fields of every version, so the prefix decodes identically.
    let (magic, version) = peek_header_prefix(header_data)?;
    if magic != *BUNDLE_MAGIC {
        return Err("Invalid magic bytes, expected FRC1".to_string());
    }
    if version > BUNDLE_VERSION {
        return Err(format!(
            "Unsupported bundle version {} (this engine supports up to {})",
            version, BUNDLE_VERSION
        ));
    }
    if version < MIN_SUPPORTED_VERSION {
        return Err(format!(
            "Bundle version {version} is no longer supported (oldest readable is \
             {MIN_SUPPORTED_VERSION}); rebuild it with a current `frensense bundle`"
        ));
    }

    let header: BundleHeader = if version == 7 {
        // v7 layout: the pre-trust shape, widened with the conservative
        // community default (no bundle written before v8 was certified).
        let legacy: BundleHeaderV7 =
            bincode::deserialize(header_data).map_err(|e| e.to_string())?;
        BundleHeader {
            magic: legacy.magic,
            version: legacy.version,
            pattern_count: legacy.pattern_count,
            checksum: legacy.checksum,
            vocabulary: legacy.vocabulary,
            requires_engine: legacy.requires_engine,
            built_by_engine: legacy.built_by_engine,
            trust: BundleTrust::Community,
        }
    } else if version < 7 {
        // v6-and-earlier layout: decode the frozen shape, then widen it.
        let legacy: BundleHeaderV6 =
            bincode::deserialize(header_data).map_err(|e| e.to_string())?;
        BundleHeader {
            magic: legacy.magic,
            version: legacy.version,
            pattern_count: legacy.pattern_count,
            checksum: legacy.checksum,
            vocabulary: None,
            requires_engine: None,
            built_by_engine: None,
            trust: BundleTrust::Community,
        }
    } else {
        bincode::deserialize(header_data).map_err(|e| e.to_string())?
    };

    let payload_data = &bytes[4 + header_len..];
    let actual_checksum = blake3::hash(payload_data);
    if actual_checksum.as_bytes() != &header.checksum {
        return Err("Bundle checksum mismatch (corrupted data)".to_string());
    }

    check_engine_compatibility(&header)?;

    Ok((header, payload_data))
}

/// Decode magic and version from a header without knowing its full shape.
///
/// Both are the first fields of every version of [`BundleHeader`], and bincode
/// 1.x encodes them fixed-width little-endian, so the prefix is stable.
pub(crate) fn peek_header_prefix(header_data: &[u8]) -> Result<([u8; 4], u32), String> {
    if header_data.len() < 8 {
        return Err(format!(
            "Bundle header truncated ({} bytes, need at least 8)",
            header_data.len()
        ));
    }
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&header_data[0..4]);
    let mut version_bytes = [0u8; 4];
    version_bytes.copy_from_slice(&header_data[4..8]);
    Ok((magic, u32::from_le_bytes(version_bytes)))
}

/// Deserialize a payload from the .frc binary format.
///
/// # Errors
///
/// Returns [`read_bundle_parts`]'s error for a truncated bundle, the version
/// gate's message for a bundle this build cannot read, or the deserializer's
/// message when the payload does not match `T`.
pub fn read_bundle<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<(BundleHeader, T), String> {
    let (header, payload_data) = read_bundle_parts(bytes)?;
    let payload: T = bincode::deserialize(payload_data).map_err(|e| e.to_string())?;
    Ok((header, payload))
}
