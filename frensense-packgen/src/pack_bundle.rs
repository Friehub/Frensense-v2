// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The committed default pack, assembled into the `.frc` envelope.

use frensense_bundler::format::{write_bundle, BundlePayload};

use crate::vocab::{default_policy_meta, default_sink_roles};
use crate::{default_pack_entries, store_hints};

/// Serialize [`default_pack_entries`] into the `.frc` envelope: zero patterns,
/// empty `policy_pack`, no sanitizer scopes. Side tables: declared policy tiers
/// from [`default_policy_meta`], store-sink base kinds from [`store_hints`] and
/// package-scoped sink roles from [`default_sink_roles`]. Used by the drift
/// tests and by `--out`.
pub fn build_default_bundle() -> Vec<u8> {
    let payload = BundlePayload::new(
        Vec::new(),               // patterns
        default_pack_entries(),   // learned_facts
        Vec::new(),               // policy_pack (authored policies)
        Vec::new(),               // sanitizer_scopes
        default_policy_meta(),    // policy_meta: declared tiers (#243)
        Vec::new(),               // sanitizer_args
        store_hints::scopes(),    // sink_base_kinds
        // A bare or dotted pack sink carries its role in the entry itself
        // (`LanguageSink`); a package-scoped one installs from a slots entry,
        // which has no role field, so its role and label ride here (#237).
        default_sink_roles(),     // sink_roles
    );
    write_bundle(&payload, 0).unwrap_or_else(|e| panic!("default pack serialization failed: {e}"))
}
