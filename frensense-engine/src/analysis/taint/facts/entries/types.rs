// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use std::collections::BTreeSet;

use super::*;
use crate::checks::memory_summary::CapacitySpec;

/// One learned fact as persisted in a `.frc` bundle. A tagged union over the
/// three fact kinds, serde-friendly, decodable into a [`FactTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
pub enum LearnedFactEntry {
    /// A taint source pattern: a call name or member-access path whose
    /// result carries attacker-controlled data. Merged into the scan's
    /// [`crate::analysis::taint::config::TaintConfig::sources`] so bundles teach new frameworks without
    /// touching the built-in tables. Matches by full name or, for dotted
    /// entries, by last segment (same convention as sinks).
    Source {
        /// Call name or member-access path whose result is attacker-controlled.
        pattern: String,
        /// Optional package qualification: when set, the entry only applies where this package is in scope.
        #[cfg_attr(feature = "serialize", serde(default))]
        package: Option<String>,
    },
    /// A taint sink: a call that is dangerous when tainted data reaches one of its argument slots.
    Sink {
        /// Call name matched against the call's last segment.
        call: String,
        /// Optional package qualification: when set, the entry only applies where this package is in scope.
        #[cfg_attr(feature = "serialize", serde(default))]
        package: Option<String>,
        /// Dangerous argument slots; empty = all slots dangerous.
        dangerous_args: BTreeSet<usize>,
        /// Whether non-dangerous slots are safe binding channels.
        binding_args_safe: bool,
    },
    /// A sanitizer: a call that neutralizes taint on the value it processes.
    Sanitizer {
        /// Name of the sanitizing call.
        call: String,
        /// Optional package qualification: when set, the entry only applies where this package is in scope.
        #[cfg_attr(feature = "serialize", serde(default))]
        package: Option<String>,
        /// Sanitizer-kind label; see [`SanitizerFact::kind`].
        kind: String,
        /// Whether this is a guard-style sanitizer; see [`SanitizerFact::guard_style`].
        guard_style: bool,
    },
    /// Install a corpus-verified co-occurrence policy (the generalized
    /// check fact; see [`PolicyFact`]).
    Policy {
        /// Stable rule id reported when the policy is violated.
        rule: String,
        /// Trigger call (last segment matched) that raises the policy question.
        when_call: String,
        /// Requirements that must hold for the trigger to be compliant.
        #[cfg_attr(feature = "serialize", serde(default))]
        require: Vec<PolicyRequirement>,
        /// Where the trigger and requirements are evaluated.
        #[cfg_attr(feature = "serialize", serde(default))]
        scope: PolicyScope,
        /// Advisory text shown to the user.
        message: String,
        /// Advisory severity hint: `"warning"` or `"critical"`.
        severity: String,
    },
    /// Install a corpus-verified non-dataflow check.
    Check {
        /// Stable rule id reported on a match.
        rule: String,
        /// Trigger: a call whose last segment matches this name fires the rule.
        call: String,
        /// Advisory text shown to the user.
        message: String,
        /// Advisory severity hint: `"warning"` or `"critical"`.
        severity: String,
        /// Fire only when this guard call is absent from the function
        /// ("trigger without enforcement"). `None` = presence-only.
        #[cfg_attr(feature = "serialize", serde(default))]
        unless_guard: Option<String>,
        /// Fire only when the trigger's argument is NOT compared against a
        /// literal bound with one of these operators (inline enforcement).
        /// `None` = no range qualification.
        #[cfg_attr(feature = "serialize", serde(default))]
        unless_range_check: Option<Vec<String>>,
    },
    /// Install a corpus-verified memory allocation or deallocation contract.
    MemoryContract {
        /// Function or method name the contract describes.
        name: String,
        /// Whether a call returns freshly allocated heap memory.
        returns_fresh: bool,
        /// Capacity of the returned buffer.
        return_capacity: CapacitySpec,
        /// Zero-based parameter indices the call frees or consumes.
        consumes_params: Vec<usize>,
    },
    /// A weak cryptographic primitive or selector rule.
    WeakCrypto(WeakCryptoFact),
    /// Guard bypass parameters (containment check helpers or credential sinks).
    GuardBypass(GuardBypassFact),
    /// Schema validation builders, enforcers, or keywords.
    SchemaPolicy(SchemaPolicyFact),
    /// Dynamic AST grammar role mapping taught by a bundle.
    GrammarRole {
        /// Language key the mapping applies to.
        language: String,
        /// Tree-sitter node kind being mapped.
        node_kind: String,
        /// Role assigned to nodes of that kind.
        role: TeachableNodeRole,
    },
    /// Dynamic AST grammar feature taught by a bundle.
    GrammarFeature {
        /// Language key the mapping applies to.
        language: String,
        /// Tree-sitter node kind being flagged.
        node_kind: String,
        /// Syntactic feature nodes of that kind have.
        feature: GrammarFeature,
    },
    /// Register a custom memory allocator function name.
    Allocator {
        /// Function name of the allocator.
        name: String,
    },
    /// Register a custom memory deallocator function name.
    Deallocator {
        /// Function name of the deallocator.
        name: String,
    },
    /// Register an IDOR-class finder sink and optional custom IDOR query payload keys.
    IdorFinderSink {
        /// Finder call name.
        call: String,
        /// Query-payload keys that count as an object-level identity payload for this finder.
        keys: Vec<String>,
    },
    /// Register an IDOR-class query payload key (e.g. "tenant_id", "workspace_id").
    IdorKey {
        /// Query-payload key name.
        key: String,
    },
    /// Register a taint propagator rule for a function/method.
    Propagator {
        /// Call name the rule applies to.
        call: String,
        /// Argument slots whose taint flows to the result.
        input_args: Vec<usize>,
        /// Whether the result stays tainted when an input is tainted.
        preserves_taint: bool,
    },
    /// Register a string pattern indicating a denylist-style guard comparison.
    GuardDenylistPattern {
        /// Pattern string marking a denylist-style comparison.
        pattern: String,
    },
    /// Register/extend an allocation-size integer-overflow rule: the corpus
    /// declares the prover rule id, wrap threshold, and advisory; the
    /// engine's stable prover evaluates it (CWE-190 -> CWE-680).
    IntegerOverflowRule {
        /// Prover rule id.
        rule: String,
        /// Largest value the size computation may reach without wrapping; a computation whose proven maximum exceeds it is reported.
        wrap_threshold: u128,
        /// Advisory severity hint.
        severity: String,
        /// Advisory text shown to the user.
        message: String,
    },
    /// Substring-hint vocabulary for one hint table (Phase 6 format
    /// extension): bundles extend the URL/security/auth/credential hint
    /// sets the same way the spec seed provides them.
    Hints {
        /// Which hint table the values extend.
        kind: HintKind,
        /// Substring hints to add to that table.
        values: Vec<String>,
    },
    /// A weak-primitive policy rule (weak digest selectors), the bundle
    /// form of the bootstrap weak-hash table.
    WeakPrimitiveRule {
        /// Stable rule id reported on a match.
        rule_id: String,
        /// Calls whose selector argument names the algorithm.
        selector_calls: Vec<String>,
        /// Calls that are weak primitives by name alone, with no selector.
        bare_calls: Vec<String>,
        /// Argument slot of the selector in `selector_calls`.
        selector_slot: usize,
        /// Selector values considered weak.
        weak_selectors: Vec<String>,
        /// Whether the rule only fires in a credential-handling context.
        requires_credential_context: bool,
        /// Advisory severity hint.
        severity: String,
        /// Advisory text shown to the user.
        message: String,
    },
    /// A string-literal insecure-configuration selector rule (the bundle
    /// form of the bootstrap insecure-config table).
    InsecureConfigRule {
        /// Selector prefix identifying the configuration family.
        prefix: String,
        /// String literals that mark an insecure setting.
        selectors: Vec<String>,
        /// Stable rule id reported on a match.
        rule_id: String,
        /// Advisory severity hint.
        severity: String,
        /// Advisory text shown to the user.
        message: String,
    },
    /// A minimum-key-size rule for a key-generation call (the bundle form
    /// of the bootstrap key-size table).
    KeySizeRule {
        /// Stable rule id reported on a match.
        rule_id: String,
        /// Key-generation call.
        call: String,
        /// Argument slot holding the key size.
        slot: usize,
        /// Minimum acceptable key size in bits.
        min_bits: i64,
        /// Key kind the rule covers (for example the algorithm family).
        kind: String,
        /// Advisory severity hint.
        severity: String,
        /// Advisory text shown to the user.
        message: String,
    },
    /// Known wrapper calls whose entire purpose is hashing: the bundle
    /// form of the bootstrap suspicious-hash-wrapper vocabulary.
    SuspiciousHashWrappers {
        /// Wrapper call names.
        calls: Vec<String>,
    },
    /// A buffer-manipulation builtin with destination/source/length slots:
    /// the bundle form of the bootstrap buffer vocabulary.
    BufferBuiltin {
        /// Builtin name.
        name: String,
        /// Argument slot of the destination buffer, if the builtin has one.
        dst_arg: Option<usize>,
        /// Argument slot of the source buffer, if the builtin has one.
        src_arg: Option<usize>,
        /// Argument slot of the length.
        len_arg: usize,
    },

    // ── Phase 6.2: language-keyed default-pack knowledge ──────────────────
    // These variants carry the per-language provider tables that used to
    // seed through `LanguageSpec::known_*` methods. They are applied by
    // `apply_language_entries` (config + facts together), filtered by the
    // scan's languages; `"*"` matches every language. Family bundles keep
    // using the language-agnostic variants above.
    /// An all-arguments dangerous sink for one language, with the role the
    /// pack generator derived from its vocabulary label (snake_case
    /// [`crate::analysis::taint::role::SinkRole`] name).
    LanguageSink {
        /// Language key the entry applies to; `"*"` matches every language.
        language: String,
        /// Call name of the sink.
        call: String,
        /// Snake-case [`crate::analysis::taint::role::SinkRole`] name.
        role: String,
    },
    /// Per-slot sink rules for one language (the generator's per-language
    /// sink signature vocabulary): which argument slots are
    /// dangerous / binding-safe.
    LanguageSinkSlots {
        /// Language key the entry applies to; `"*"` matches every language.
        language: String,
        /// Call name of the sink.
        call: String,
        /// Optional package qualification: when set, the entry only applies where this package is in scope.
        #[cfg_attr(feature = "serialize", serde(default))]
        package: Option<String>,
        /// Dangerous argument slots; empty means every slot.
        dangerous_args: BTreeSet<usize>,
        /// Whether non-dangerous slots are safe binding channels.
        binding_args_safe: bool,
    },
    /// An IDOR-class finder sink for one language (the generator's
    /// per-language IDOR vocabulary).
    LanguageIdorSink {
        /// Language key the entry applies to.
        language: String,
        /// Finder call name.
        call: String,
        /// Query-payload keys that count as an identity payload.
        keys: Vec<String>,
    },
    /// A taint source pattern for one language (the generator's per-language
    /// source vocabulary and the conventional request-parameter names).
    LanguageSource {
        /// Language key the entry applies to.
        language: String,
        /// Call name or member-access path whose result is attacker-controlled.
        pattern: String,
        /// Optional package qualification: when set, the entry only applies where this package is in scope.
        #[cfg_attr(feature = "serialize", serde(default))]
        package: Option<String>,
    },
    /// A sanitizer call for one language (the generator's per-language
    /// sanitizer vocabulary, with the predicate-guard
    /// classification precomputed by the pack generator).
    LanguageSanitizer {
        /// Language key the entry applies to.
        language: String,
        /// Name of the sanitizing call.
        call: String,
        /// Optional package qualification: when set, the entry only applies where this package is in scope.
        #[cfg_attr(feature = "serialize", serde(default))]
        package: Option<String>,
        /// Sanitizer-kind label; see [`SanitizerFact::kind`].
        kind: String,
        /// Whether this is a guard-style sanitizer; see [`SanitizerFact::guard_style`].
        guard_style: bool,
    },
    /// A taint propagator rule for one language (the generator's
    /// per-language propagator vocabulary).
    LanguagePropagator {
        /// Language key the entry applies to.
        language: String,
        /// Call name the rule applies to.
        call: String,
        /// Argument slot whose taint flows to the result, if any.
        tainted_arg: Option<usize>,
        /// Whether the receiver's taint flows to the result.
        tainted_receiver: bool,
    },
    /// A session-root accessor for one language (the generator's
    /// per-language session-root vocabulary).
    LanguageSessionRoot {
        /// Language key the entry applies to.
        language: String,
        /// Name of the session-root accessor.
        root: String,
    },
    /// A route-registration call pattern for one language (the generator's
    /// per-language route vocabulary, formerly read from the language
    /// spec), keyed for the lowering
    /// harness.
    LanguageRoutePattern {
        /// Language key the entry applies to.
        language: String,
        /// Route-registration call pattern.
        pattern: String,
    },
    /// Stack-frame allocators (`alloca`, ...) - the leak checker's
    /// frame-lifetime exclusion set (Phase 6.5: moved from the spec seed
    /// into the pack; `GuardDenylistPattern` already carries the guard
    /// denylist the same way).
    StackAllocators {
        /// Stack-frame allocator names.
        values: Vec<String>,
    },
    /// Collection constructors (`Set`, `Map`) whose literal elements the
    /// allowlist-definition check reads (Phase 6.5, pack-seeded).
    CollectionConstructors {
        /// Collection constructor names.
        values: Vec<String>,
    },
    /// Schema-describing methods (`describe`, `description`) for the
    /// schema-policy check (Phase 6.5, pack-seeded).
    SchemaDescribeMethods {
        /// Schema-describing method names.
        values: Vec<String>,
    },
    /// String literals that compare as the language's null pointer
    /// (`NULL`) for the leak checker (Phase 6.5, pack-seeded).
    NullTokens {
        /// Literals that compare as the null pointer.
        values: Vec<String>,
    },
    /// Read-accessor method names of trusted session stores (`get`)
    /// (Phase 6.5, pack-seeded).
    SessionAccessors {
        /// Read-accessor method names of session stores.
        values: Vec<String>,
    },
    /// Formal parameter names receiving the implicit receiver (`self`,
    /// `this`) (Phase 6.5, pack-seeded).
    ReceiverParams {
        /// Parameter names that receive the implicit receiver.
        values: Vec<String>,
    },
    /// HTTP-method verbs that are ambiguous as bare last-segment call
    /// names (routers `app.get`, maps `m.set`, http clients `got.post`,
    /// caches `kv.put` all share them). A dotted sink entry with one of
    /// these last segments arms receiver gating: the call only counts as
    /// a sink when its receiver root is a declared client root (the
    /// entry's first segment). Phase 6.6: moved from
    /// `LanguageSpec::known_ambiguous_verbs` (a trait default no
    /// provider ever overrode) into the pack, one entry per language.
    LanguageAmbiguousVerbs {
        /// Language key the entry applies to.
        language: String,
        /// Verbs that are ambiguous as bare call names.
        values: Vec<String>,
    },
    /// A package-scoped co-occurrence policy (Phase 7: PolicyFact gained a
    /// `package` field so a learned policy only fires in files that import
    /// that package). Appended at the end so bincode variant indices for
    /// existing v6 bundles stay stable: old bundles deserialize the
    /// unscoped `Policy` variant (package = None) exactly as before.
    PolicyScoped {
        /// Stable rule id reported when the policy is violated.
        rule: String,
        /// Trigger call (last segment matched) that raises the policy question.
        when_call: String,
        /// Requirements that must hold for the trigger to be compliant.
        #[cfg_attr(feature = "serialize", serde(default))]
        require: Vec<PolicyRequirement>,
        /// Where the trigger and requirements are evaluated.
        #[cfg_attr(feature = "serialize", serde(default))]
        scope: PolicyScope,
        /// Advisory text shown to the user.
        message: String,
        /// Advisory severity hint: `"warning"` or `"critical"`.
        severity: String,
        /// Only fire in files that import this package.
        package: String,
    },
    /// Global-only builtin sink marker (appended last: bincode encodes the
    /// variant index first, so existing wire bytes keep decoding unchanged).
    /// Marks the language's already-published `LanguageSink` entry with the
    /// `global_only` runtime flag: the bare call form is the sink, while a
    /// receiver-qualified call (`engine.eval(x)`) matches only once its
    /// origin resolves to a known package (WI-12).
    LanguageSinkGlobalOnly {
        /// Language key of the sink entry being marked.
        language: String,
        /// Call name of the sink entry being marked.
        call: String,
    },
    /// Appended last (bincode encodes the variant index first, so existing
    /// wire bytes keep decoding unchanged): the SAME rule as
    /// `IntegerOverflowRule` with the unbounded-operand modality taught -
    /// the engine may fire on a size multiplication whose BOTH operands
    /// are unboundedly dynamic (`malloc(rows * cols)` CVE-190 shape).
    /// New intent must be added as its own trailing variant; never insert
    /// a variant before an established one.
    IntegerOverflowUnboundedRule {
        /// Prover rule id.
        rule: String,
        /// Largest value the size computation may reach without wrapping; a computation whose proven maximum exceeds it is reported.
        wrap_threshold: u128,
        /// Advisory severity hint.
        severity: String,
        /// Advisory text shown to the user.
        message: String,
    },
    /// The role and label of a package-scoped sink row, in the
    /// `<role>[:<label>]` form [`Self::LanguageSink`] uses (appended last:
    /// bincode encodes the variant index first, so existing wire bytes keep
    /// decoding unchanged).
    ///
    /// A package-scoped row has no universal `LanguageSink` twin to inherit
    /// a role from, and its slot fact carries only the argument layout:
    /// without this entry a scoped-only sink (`mongoose.findOneAndUpdate`)
    /// installed as `Other`, so the finding lost its class and no
    /// role-gated sanitizer could reach it.
    LanguageSinkScopedRole {
        /// Language key the entry applies to; `"*"` matches every language.
        language: String,
        /// Call name of the sink row being classified.
        call: String,
        /// Package the scoped row is declared under.
        package: String,
        /// Role string, `<snake_case role>[:<label slug>]`.
        role: String,
    },
    /// An HTTP client call that issues a request from inside the program
    /// (`fetch`, `axios.get`, `requests.get`, `http.Get`), keyed by language.
    /// This is the client side of the cross-runtime route join: the server
    /// side is `LanguageRoutePattern` plus the handler IR's `route_paths`.
    LanguageHttpClient {
        /// Language key the entry applies to.
        language: String,
        /// Client call as it appears at the call site (dotted for method
        /// calls: `axios.get`, `requests.post`, `http.Get`).
        call: String,
    },
}
