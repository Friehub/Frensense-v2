// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::super::frc::BundleHeader;
use super::super::legacy::LearnedFactEntryV5;
use super::legacy::V4Pattern;
use frensense_engine::analysis::taint::facts::{AuthoredPolicyEntry, LearnedFactEntry};

/// Per-family advisory metadata.
///
/// The facts pipeline writes one pattern per corpus family
/// carrying the human-facing advisory fields (CWE, CVSS, OWASP, severity).
/// Flow knowledge is NOT here, it is in `learned_facts`, which the engine
/// consumes.
///
/// `rules` is the join back to scanner output: the finding identities
/// (checker rule ids, learned sink names) published from the family, so
/// the consumer's advisory path can attach this metadata to the findings
/// the family's facts cause. v4 bundles predate the join and load with
/// an empty list.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct BundlePattern {
    pub id: String,
    #[serde(default)]
    pub observation: Option<String>,
    #[serde(default)]
    pub impact: Option<String>,
    #[serde(default)]
    pub improvement: Option<String>,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub owasp: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    /// Finding identities this family's advisory applies to (see the type
    /// docs); filled by the builder from the family's published facts.
    #[serde(default)]
    pub rules: Vec<String>,
}

impl From<V4Pattern> for BundlePattern {
    fn from(pattern: V4Pattern) -> Self {
        BundlePattern {
            id: pattern.id,
            observation: pattern.observation,
            impact: pattern.impact,
            improvement: pattern.improvement,
            cwe: pattern.cwe,
            cvss: pattern.cvss,
            owasp: pattern.owasp,
            severity: pattern.severity,
            rules: Vec::new(),
        }
    }
}

/// The v5 payload: learned facts plus the authored-policy section.
/// Kept frozen with `LearnedFactEntryV5` so v5 bundles keep loading cleanly.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct BundlePayloadV5 {
    pub patterns: Vec<BundlePattern>,
    #[serde(default)]
    pub learned_facts: Vec<LearnedFactEntryV5>,
    #[serde(default)]
    pub policy_pack: Vec<AuthoredPolicyEntry>,
}

/// The modern v6 payload: supports package-qualified provenance facts
/// in [`LearnedFactEntry`] for multi-framework disambiguation without FP explosions.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct BundlePayloadV6 {
    pub patterns: Vec<BundlePattern>,
    #[serde(default)]
    pub learned_facts: Vec<LearnedFactEntry>,
    #[serde(default)]
    pub policy_pack: Vec<AuthoredPolicyEntry>,
}

/// Class scope published for a sanitizer fact with the same `(call,
/// package)` in the same payload.
///
/// v8 moved this out of `LearnedFactEntry::Sanitizer` and out of the engine's
/// `SanitizerFact`, whose published shape must not change: the fact stays a
/// plain sanitizer, and the consumer applies the scope with
/// [`frensense_engine::analysis::taint::facts::FactTable::scope_sanitizer`].
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SanitizerScope {
    /// Sanitizing call name the scope applies to.
    pub call: String,
    /// Package qualification the scope applies to (`None` = unscoped).
    pub package: Option<String>,
    /// Vulnerability classes the sanitizer defeats (`*` = wildcard).
    pub classes: Vec<String>,
    /// Corpus family that taught the sanitizer, for suppression provenance.
    pub family: Option<String>,
}

impl SanitizerScope {
    /// A class scope for one sanitizer fact. `classes` may be empty (a bundle
    /// that ships a sanitizer with no scope is withheld on load).
    #[must_use]
    pub fn new(
        call: String,
        package: Option<String>,
        classes: Vec<String>,
        family: Option<String>,
    ) -> Self {
        Self {
            call,
            package,
            classes,
            family,
        }
    }
}

/// Reporting metadata published for a policy fact with the same `rule` in the
/// same payload: its precision tier and lifecycle state.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyMeta {
    /// Rule id of the policy this decorates.
    pub rule: String,
    /// Reporting tier (`stable`, `beta`, `hygiene`, `experimental`).
    pub tier: String,
    /// Lifecycle: `active` (default), `deprecated` or `removed`.
    pub status: String,
}

impl PolicyMeta {
    /// Build one metadata row. `#[non_exhaustive]` keeps a later payload free
    /// to add a field without breaking authors, so authoring goes through here.
    #[must_use]
    pub fn new(
        rule: impl Into<String>,
        tier: impl Into<String>,
        status: impl Into<String>,
    ) -> Self {
        Self {
            rule: rule.into(),
            tier: tier.into(),
            status: status.into(),
        }
    }
}

/// The v8 payload: v6 facts plus the metadata tables that the engine's
/// published fact types cannot carry.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct BundlePayloadV8 {
    pub patterns: Vec<BundlePattern>,
    #[serde(default)]
    pub learned_facts: Vec<LearnedFactEntry>,
    #[serde(default)]
    pub policy_pack: Vec<AuthoredPolicyEntry>,
    /// Class scope for sanitizer facts in `learned_facts`.
    #[serde(default)]
    pub sanitizer_scopes: Vec<SanitizerScope>,
    /// Tier/lifecycle for policy facts in `learned_facts`.
    #[serde(default)]
    pub policy_meta: Vec<PolicyMeta>,
}

/// Argument slots published for a sanitizer fact with the same `(call,
/// package)` in the same payload (v9+).
///
/// [`frensense_engine::analysis::taint::facts::SanitizerFact::sanitizes_args`]
/// is a published engine field that no fact variant carries, so - exactly like
/// the class scope - it rides in a payload side table and the consumer applies
/// it with `FactTable::scope_sanitizer_with_args`. No entry (or an empty
/// `args`) is the legacy "all arguments" reading.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SanitizerArgScope {
    /// Sanitizing call name the slots apply to.
    pub call: String,
    /// Package qualification the slots apply to (`None` = unscoped).
    pub package: Option<String>,
    /// Argument slots the call validates, in declaration order.
    pub args: Vec<usize>,
}

/// The v9 payload: v8 plus the argument-slot table for sanitizer facts.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct BundlePayloadV9 {
    pub patterns: Vec<BundlePattern>,
    #[serde(default)]
    pub learned_facts: Vec<LearnedFactEntry>,
    #[serde(default)]
    pub policy_pack: Vec<AuthoredPolicyEntry>,
    #[serde(default)]
    pub sanitizer_scopes: Vec<SanitizerScope>,
    #[serde(default)]
    pub policy_meta: Vec<PolicyMeta>,
    /// Argument slots validated by the sanitizer facts in `learned_facts`.
    #[serde(default)]
    pub sanitizer_args: Vec<SanitizerArgScope>,
}

/// Base kinds a store sink may fire on (v10+).
///
/// `SinkSignature::base_kinds` is an engine field no entry variant carries, so
/// - like the sanitizer class scope - it rides in a payload side table keyed by
/// `(call, package)`. No entry (or empty `kinds`) is the legacy any-receiver
/// reading. The consumer applies it with
/// [`FactTable::qualify_sink_base_kinds`](frensense_engine::analysis::taint::facts::FactTable::qualify_sink_base_kinds).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SinkBaseKindScope {
    /// Store sink field name (`innerHTML`).
    pub call: String,
    /// Package qualification the kinds apply to (`None` = unscoped).
    pub package: Option<String>,
    /// Calls (or declared type names) a receiver must come from.
    pub kinds: Vec<String>,
}

impl SinkBaseKindScope {
    /// Build one hint. The struct is `non_exhaustive` so a later payload can
    /// add a field without breaking authors.
    #[must_use]
    pub fn new(call: impl Into<String>, package: Option<String>, kinds: Vec<String>) -> Self {
        Self {
            call: call.into(),
            package,
            kinds,
        }
    }
}

/// Role and label published for a sink fact with the same `(call, package)`
/// in the same payload (v11+).
///
/// `SinkSignature::role` / `SinkSignature::label` are engine fields no entry
/// variant carries, and pack sanitizers are role-gated. A learned sink
/// published without a role is cut by no sanitizer at all, so a family whose
/// negative proves a real sanitizer could never publish. The role therefore
/// rides in a payload side table and the consumer applies it with
/// [`FactTable::qualify_sink_role`](frensense_engine::analysis::taint::facts::FactTable::qualify_sink_role).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SinkRoleScope {
    /// Sink call name the role applies to.
    pub call: String,
    /// Package qualification the role applies to (`None` = unscoped).
    pub package: Option<String>,
    /// Snake-case [`SinkRole`](frensense_lang::severity::SinkRole) tag.
    pub role: String,
    /// Semantic label slug the class implies (`sql`, `command`, ...).
    pub label: Option<String>,
}

impl SinkRoleScope {
    /// Build one role entry. The struct is `non_exhaustive` so a later payload
    /// can add a field without breaking authors.
    #[must_use]
    pub fn new(call: impl Into<String>, package: Option<String>, role: impl Into<String>) -> Self {
        Self {
            call: call.into(),
            package,
            role: role.into(),
            label: None,
        }
    }

    /// Set the semantic label slug (builder style, so `new` keeps its shape).
    #[must_use]
    pub fn with_label(mut self, label: Option<String>) -> Self {
        self.label = label;
        self
    }
}

/// The v10 payload: v9 plus the store-sink base-kind table.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[non_exhaustive]
pub struct BundlePayloadV10 {
    pub patterns: Vec<BundlePattern>,
    #[serde(default)]
    pub learned_facts: Vec<LearnedFactEntry>,
    #[serde(default)]
    pub policy_pack: Vec<AuthoredPolicyEntry>,
    #[serde(default)]
    pub sanitizer_scopes: Vec<SanitizerScope>,
    #[serde(default)]
    pub policy_meta: Vec<PolicyMeta>,
    #[serde(default)]
    pub sanitizer_args: Vec<SanitizerArgScope>,
    /// Base kinds for store sinks in `learned_facts`.
    #[serde(default)]
    pub sink_base_kinds: Vec<SinkBaseKindScope>,
}

impl BundlePayloadV10 {
    /// Build a payload. `#[non_exhaustive]` keeps later versions free to add a
    /// table without breaking authors; this constructor is the authoring API.
    #[must_use]
    pub fn new(
        patterns: Vec<BundlePattern>,
        learned_facts: Vec<LearnedFactEntry>,
        policy_pack: Vec<AuthoredPolicyEntry>,
        sanitizer_scopes: Vec<SanitizerScope>,
        policy_meta: Vec<PolicyMeta>,
        sanitizer_args: Vec<SanitizerArgScope>,
        sink_base_kinds: Vec<SinkBaseKindScope>,
    ) -> Self {
        Self {
            patterns,
            learned_facts,
            policy_pack,
            sanitizer_scopes,
            policy_meta,
            sanitizer_args,
            sink_base_kinds,
        }
    }
}

/// The v11 payload: v10 plus the sink role/label table.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[non_exhaustive]
pub struct BundlePayloadV11 {
    pub patterns: Vec<BundlePattern>,
    #[serde(default)]
    pub learned_facts: Vec<LearnedFactEntry>,
    #[serde(default)]
    pub policy_pack: Vec<AuthoredPolicyEntry>,
    #[serde(default)]
    pub sanitizer_scopes: Vec<SanitizerScope>,
    #[serde(default)]
    pub policy_meta: Vec<PolicyMeta>,
    #[serde(default)]
    pub sanitizer_args: Vec<SanitizerArgScope>,
    #[serde(default)]
    pub sink_base_kinds: Vec<SinkBaseKindScope>,
    /// Role/label for sink facts in `learned_facts`.
    #[serde(default)]
    pub sink_roles: Vec<SinkRoleScope>,
}

impl BundlePayloadV11 {
    /// Build a payload. `#[non_exhaustive]` keeps later versions free to add a
    /// table without breaking authors; this constructor is the authoring API.
    #[must_use]
    pub fn new(
        patterns: Vec<BundlePattern>,
        learned_facts: Vec<LearnedFactEntry>,
        policy_pack: Vec<AuthoredPolicyEntry>,
        sanitizer_scopes: Vec<SanitizerScope>,
        policy_meta: Vec<PolicyMeta>,
        sanitizer_args: Vec<SanitizerArgScope>,
        sink_base_kinds: Vec<SinkBaseKindScope>,
        sink_roles: Vec<SinkRoleScope>,
    ) -> Self {
        Self {
            patterns,
            learned_facts,
            policy_pack,
            sanitizer_scopes,
            policy_meta,
            sanitizer_args,
            sink_base_kinds,
            sink_roles,
        }
    }
}

/// Alias for the latest bundle payload.
pub type BundlePayload = BundlePayloadV11;

#[derive(Debug, Clone)]
pub struct LoadedBundle {
    pub header: BundleHeader,
    pub patterns: Vec<BundlePattern>,
    /// Learned facts from §9 (empty for legacy bundles).
    pub learned_facts: Vec<LearnedFactEntry>,
    /// Authored policy entries (empty for v4 and legacy bundles).
    pub policy_pack: Vec<AuthoredPolicyEntry>,
    /// Sanitizer class scopes (empty before v8).
    pub sanitizer_scopes: Vec<SanitizerScope>,
    /// Policy tier/lifecycle metadata (empty before v8).
    pub policy_meta: Vec<PolicyMeta>,
    /// Sanitizer argument-slot scopes (empty before v9).
    pub sanitizer_args: Vec<SanitizerArgScope>,
    /// Store-sink base kinds (empty before v10).
    pub sink_base_kinds: Vec<SinkBaseKindScope>,
    /// Sink roles and labels (empty before v11).
    pub sink_roles: Vec<SinkRoleScope>,
}

/// One sanitizer fact's published qualification, resolved for install.
///
/// The class scope and the argument-slot scope live in separate payload
/// tables keyed by `(call, package)`; this view joins them once so a consumer
/// applies both with one call and cannot apply half of a fact.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct EffectiveSanitizerScope<'a> {
    /// Sanitizing call name.
    pub call: &'a str,
    /// Package qualification (`None` = unscoped).
    pub package: Option<&'a str>,
    /// Classes the fact was proven to defeat (empty = legacy universal).
    pub classes: &'a [String],
    /// Argument slots the fact validates (empty = all arguments).
    pub args: &'a [usize],
    /// Teaching family, for suppression provenance.
    pub family: Option<&'a str>,
}
