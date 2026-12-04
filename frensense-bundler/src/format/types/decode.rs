// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::super::frc::read_bundle_parts;
use super::legacy::V4Payload;
use super::{
    BundlePattern, BundlePayloadV10, BundlePayloadV11, BundlePayloadV5, BundlePayloadV6,
    BundlePayloadV8, BundlePayloadV9, LoadedBundle, PolicyMeta, SanitizerArgScope, SanitizerScope,
    SinkBaseKindScope, SinkRoleScope,
};
use frensense_engine::analysis::taint::facts::{AuthoredPolicyEntry, LearnedFactEntry};

/// One decoded payload, whichever envelope version it came from.
struct PayloadParts {
    patterns: Vec<BundlePattern>,
    learned_facts: Vec<LearnedFactEntry>,
    policy_pack: Vec<AuthoredPolicyEntry>,
    sanitizer_scopes: Vec<SanitizerScope>,
    policy_meta: Vec<PolicyMeta>,
    sanitizer_args: Vec<SanitizerArgScope>,
    sink_base_kinds: Vec<SinkBaseKindScope>,
    sink_roles: Vec<SinkRoleScope>,
}

/// Decode a payload by envelope version: bincode is positional and
/// non-self-describing, so each version has its own frozen struct and every
/// newer field is defaulted for older bundles.
fn decode_payload(version: u32, payload_bytes: &[u8]) -> Result<PayloadParts, String> {
    // Version-branched payload load: bincode is positional and non-self-describing.
    // - >= 6: v6 payload with package-scoped LearnedFactEntry
    // - == 5: frozen v5 payload with LearnedFactEntryV5 converted to modern entries
    // - == 4: frozen v4 payload with V4Pattern and LearnedFactEntryV5 converted to modern entries
    // - < 4: legacy pattern vector
    if version < 6 {
        return decode_legacy(version, payload_bytes);
    }
    let (
        patterns,
        learned_facts,
        policy_pack,
        sanitizer_scopes,
        policy_meta,
        sanitizer_args,
        sink_base_kinds,
        sink_roles,
    ) = if version >= 11 {
        let payload: BundlePayloadV11 = bincode::deserialize(payload_bytes)
            .map_err(|e| format!("Failed to deserialize bundle: {}", e))?;
        (
            payload.patterns,
            payload.learned_facts,
            payload.policy_pack,
            payload.sanitizer_scopes,
            payload.policy_meta,
            payload.sanitizer_args,
            payload.sink_base_kinds,
            payload.sink_roles,
        )
    } else if version >= 10 {
        let payload: BundlePayloadV10 = bincode::deserialize(payload_bytes)
            .map_err(|e| format!("Failed to deserialize bundle: {}", e))?;
        (
            payload.patterns,
            payload.learned_facts,
            payload.policy_pack,
            payload.sanitizer_scopes,
            payload.policy_meta,
            payload.sanitizer_args,
            payload.sink_base_kinds,
            Vec::new(),
        )
    } else if version >= 9 {
        let payload: BundlePayloadV9 = bincode::deserialize(payload_bytes)
            .map_err(|e| format!("Failed to deserialize bundle: {}", e))?;
        (
            payload.patterns,
            payload.learned_facts,
            payload.policy_pack,
            payload.sanitizer_scopes,
            payload.policy_meta,
            payload.sanitizer_args,
            Vec::new(),
            Vec::new(),
        )
    } else if version >= 8 {
        let payload: BundlePayloadV8 = bincode::deserialize(payload_bytes)
            .map_err(|e| format!("Failed to deserialize bundle: {}", e))?;
        (
            payload.patterns,
            payload.learned_facts,
            payload.policy_pack,
            payload.sanitizer_scopes,
            payload.policy_meta,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    } else {
        let payload: BundlePayloadV6 = bincode::deserialize(payload_bytes)
            .map_err(|e| format!("Failed to deserialize bundle: {}", e))?;
        (
            payload.patterns,
            payload.learned_facts,
            payload.policy_pack,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    };

    Ok(PayloadParts {
        patterns,
        learned_facts,
        policy_pack,
        sanitizer_scopes,
        policy_meta,
        sanitizer_args,
        sink_base_kinds,
        sink_roles,
    })
}

/// Decode a bundle written before the v6 envelope: v5 carries modern-shaped
/// entries through the frozen v5 struct, v4 wraps patterns and v5 entries, and
/// anything older is an unordered pattern fingerprint that carries no facts.
fn decode_legacy(version: u32, payload_bytes: &[u8]) -> Result<PayloadParts, String> {
    let (
        patterns,
        learned_facts,
        policy_pack,
        sanitizer_scopes,
        policy_meta,
        sanitizer_args,
        sink_base_kinds,
        sink_roles,
    ) = if version == 5 {
        let payload: BundlePayloadV5 = bincode::deserialize(payload_bytes)
            .map_err(|e| format!("Failed to deserialize bundle: {}", e))?;
        (
            payload.patterns,
            payload
                .learned_facts
                .into_iter()
                .map(LearnedFactEntry::from)
                .collect(),
            payload.policy_pack,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    } else {
        match bincode::deserialize::<V4Payload>(payload_bytes) {
            Ok(payload) => (
                payload
                    .patterns
                    .into_iter()
                    .map(BundlePattern::from)
                    .collect(),
                payload
                    .learned_facts
                    .into_iter()
                    .map(LearnedFactEntry::from)
                    .collect(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            Err(e) => match bincode::deserialize::<Vec<LegacyPattern>>(payload_bytes) {
                Ok(_) => {
                    tracing::warn!(
                        "legacy fingerprint bundle loaded (version {}); no facts available",
                        version
                    );
                    (
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    )
                }
                Err(_) => return Err(format!("Failed to deserialize bundle: {}", e)),
            },
        }
    };

    Ok(PayloadParts {
        patterns,
        learned_facts,
        policy_pack,
        sanitizer_scopes,
        policy_meta,
        sanitizer_args,
        sink_base_kinds,
        sink_roles,
    })
}

pub fn load_bundle(bytes: &[u8]) -> Result<LoadedBundle, String> {
    let (header, payload_bytes) =
        read_bundle_parts(bytes).map_err(|e| format!("Failed to deserialize bundle: {}", e))?;

    let parts = decode_payload(header.version, payload_bytes)?;
    let patterns = parts.patterns;
    let learned_facts = parts.learned_facts;
    let policy_pack = parts.policy_pack;
    let sanitizer_scopes = parts.sanitizer_scopes;
    let policy_meta = parts.policy_meta;
    let sanitizer_args = parts.sanitizer_args;
    let sink_base_kinds = parts.sink_base_kinds;
    let sink_roles = parts.sink_roles;

    if patterns.len() < header.pattern_count as usize {
        tracing::warn!(
            "bundle pattern count mismatch (expected {}, loaded {})",
            header.pattern_count,
            patterns.len()
        );
    }

    Ok(LoadedBundle {
        header,
        patterns,
        learned_facts,
        policy_pack,
        sanitizer_scopes,
        policy_meta,
        sanitizer_args,
        sink_base_kinds,
        sink_roles,
    })
}

/// Legacy bundles serialized a bare pattern vector with fingerprint
/// payloads. We accept the envelope but discard the shape data.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
struct LegacyPattern {
    #[serde(default)]
    id: String,
}
