// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The non-dataflow check seam: one trait, one registry, one driver.
//!
//! Every non-dataflow check declares *how often it runs* and *how to run*;
//! the driver in `super::check_all_with_telemetry` supplies everything
//! that is common to all of them - the IR set, the whole-program value-flow
//! graph, the fact table, the package scope, the interprocedural memory
//! summaries - and owns the single finding-identity/dedup rule.
//!
//! Adding a check class is a new module plus one line in
//! `default_registry`. The driver does not change, `scan.rs` does not
//! change, and every existing check keeps its own mechanism (a proof over
//! the IR), while the *vocabulary* it consumes stays in [`FactTable`].
//!
//! Layering: the context deliberately carries no [`TaintConfig`], so a
//! non-dataflow check cannot reach into the taint engine's configuration.
//! Checks see lowered IR and facts only.
//!
//! [`TaintConfig`]: crate::analysis::taint::config::TaintConfig

use crate::analysis::forward::ProgramSvfg;
use crate::analysis::taint::facts::FactTable;
use crate::checks::CheckerFinding;
use crate::checks::memory_summary::MemorySummaryRegistry;
use crate::checks::policy::PackageScope;
use crate::ir::function::FunctionIR;

/// How often a registered check runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckScope {
    /// Once per function, with [`CheckContext::current`] set.
    Function,
    /// Once over the whole IR set, for checks that correlate definitions
    /// and guards across function boundaries.
    Program,
}

/// Everything a non-dataflow check may consult.
///
/// All fields are shared references owned by the driver for the duration
/// of one `check_all*` call; a check returns findings and never mutates
/// the context.
#[derive(Clone, Copy)]
pub(crate) struct CheckContext<'a> {
    /// Every function in the scanned program, in driver order.
    pub irs: &'a [&'a FunctionIR],
    /// The function under check: `Some` exactly when the running check is
    /// [`CheckScope::Function`].
    pub current: Option<&'a FunctionIR>,
    /// Whole-program value-flow graph, when the scan built one.
    pub prog: Option<&'a ProgramSvfg<'a>>,
    /// Built-in (pack-seeded) plus bundle-learned knowledge.
    pub facts: &'a FactTable,
    /// Package-import filter for policy facts; `None` disables filtering.
    pub pkg_scope: Option<&'a PackageScope<'a>>,
    /// Interprocedural memory summaries, inferred once per scan.
    pub summaries: &'a MemorySummaryRegistry,
}

impl std::fmt::Debug for CheckContext<'_> {
    /// Summarizes the context: the program size and the function under
    /// check. The shared knowledge tables and the diagnostic sink are left out.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckContext")
            .field("functions", &self.irs.len())
            .field("current", &self.current.map(|ir| ir.name.as_str()))
            .field("has_program_graph", &self.prog.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> CheckContext<'a> {
    /// The function under check.
    ///
    /// # Panics
    ///
    /// Panics when a [`CheckScope::Program`] check asks for a single
    /// subject: the scope method and `run` disagree, which is a
    /// programming error, not a property of the scanned code.
    pub(crate) fn ir(&self) -> &'a FunctionIR {
        self.current
            .expect("function-scoped check ran without a current function")
    }
}

/// One non-dataflow check class.
///
/// Implementations live in [`default_registry`] as thin adapters over the
/// mechanism modules, so a mechanism module stays a plain function over IR
/// and never needs to know that a registry exists.
///
/// `Sync` is required because the default registry is a `static`: every
/// implementation is stateless.
pub(crate) trait NonDataflowCheck: Sync {
    /// Stable id for this check class, used by diagnostics, per-class
    /// stats, and (future) bundle capability declarations.
    fn id(&self) -> &'static str;

    /// How often [`Self::run`] should be called by the driver.
    fn scope(&self) -> CheckScope;

    /// Run the check and return its findings. The driver deduplicates and
    /// orders the union of every check's output; a check itself makes no
    /// ordering promises and must not dedup against other checks.
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding>;
}

/// An ordered set of check classes.
///
/// Registry order is part of the output contract: the driver's final sort
/// is stable, so findings sharing a `(function, span)` key keep their
/// insertion order, which follows this list on function-scoped runs.
pub(crate) struct CheckRegistry {
    checks: &'static [&'static dyn NonDataflowCheck],
}

impl std::fmt::Debug for CheckRegistry {
    /// Lists the check ids in registry order.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.checks.iter().map(|c| c.id()))
            .finish()
    }
}

impl CheckRegistry {
    /// Construct a registry from a static slice of check references.
    #[cfg(test)]
    pub(crate) const fn from_slice(checks: &'static [&'static dyn NonDataflowCheck]) -> Self {
        Self { checks }
    }

    /// The registered check classes, in run order.
    pub(crate) fn checks(&self) -> impl Iterator<Item = &'static dyn NonDataflowCheck> + '_ {
        self.checks.iter().copied()
    }

    /// Number of registered check classes.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.checks.len()
    }

    /// Whether no check is registered (only constructible by a caller
    /// building its own registry; [`default_registry`] is never empty).
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.checks.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Adapters: one per mechanism module, in the order the driver used to chain
// them. These are the only place the registry knows a mechanism's name.
// ---------------------------------------------------------------------------

/// Weak hash / key size / insecure algorithm selectors.
struct WeakHash;
impl NonDataflowCheck for WeakHash {
    fn id(&self) -> &'static str {
        "weak_crypto"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::weak_hash::check(ctx.ir(), ctx.facts)
    }
}

/// Object-level authorization: request-keyed loads with no ownership proof.
struct AuthzObjects;
impl NonDataflowCheck for AuthzObjects {
    fn id(&self) -> &'static str {
        "authz_objects"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::authz::check(ctx.ir(), ctx.facts)
    }
}

/// Cross-runtime route join: a client request no handler serves.
struct HttpBoundary;
impl NonDataflowCheck for HttpBoundary {
    fn id(&self) -> &'static str {
        "http_boundary"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Program
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::http_boundary::check(ctx.irs, ctx.facts)
    }
}

/// Allowlist containment calls (URL/host predicates).
struct GuardBypass;
impl NonDataflowCheck for GuardBypass {
    fn id(&self) -> &'static str {
        "guard_bypass"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::guard_bypass::check(ctx.ir(), ctx.facts)
    }
}

/// Credential values reaching logs, responses, or telemetry.
struct CredentialLeak;
impl NonDataflowCheck for CredentialLeak {
    fn id(&self) -> &'static str {
        "credential_leak"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::guard_bypass::check_credentials_in(ctx.ir(), ctx.facts, ctx.irs)
    }
}

/// Schema-validation builders/enforcers (suppression vocabulary).
struct SchemaPolicy;
impl NonDataflowCheck for SchemaPolicy {
    fn id(&self) -> &'static str {
        "schema_policy"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::schema_policy::check(ctx.ir(), ctx.facts)
    }
}

/// Free-then-use / double-free / uninitialized free.
struct UseAfterFree;
impl NonDataflowCheck for UseAfterFree {
    fn id(&self) -> &'static str {
        "use_after_free"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        // The program graph upgrades discovery (callee-internal frees,
        // factory provenance); without it, parameter-consumption summaries
        // still recognise frees at call sites.
        match ctx
            .prog
            .and_then(|p| p.function_index(&ctx.ir().name).map(|fi| (p, fi)))
        {
            Some((p, fi)) => super::uaf::check_with_prog(fi, p, ctx.summaries),
            None => super::uaf::check_with_summaries(ctx.ir(), ctx.summaries),
        }
    }
}

/// Spatial memory safety (overflow / OOB read / negative index).
struct OutOfBounds;
impl NonDataflowCheck for OutOfBounds {
    fn id(&self) -> &'static str {
        "out_of_bounds"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::oob::check_with_summaries(ctx.ir(), ctx.summaries, ctx.facts)
    }
}

/// Allocation-size integer overflow.
struct IntegerOverflow;
impl NonDataflowCheck for IntegerOverflow {
    fn id(&self) -> &'static str {
        "integer_overflow"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::int_overflow::check(ctx.ir(), ctx.summaries, ctx.facts)
    }
}

/// Frame-owned allocation reaching function exit (CWE-401).
struct MemoryLeak;
impl NonDataflowCheck for MemoryLeak {
    fn id(&self) -> &'static str {
        "memory_leak"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::leak::check(ctx.ir(), ctx.summaries, ctx.facts)
    }
}

/// Corpus-verified structural checks from the fact table.
struct LearnedChecks;
impl NonDataflowCheck for LearnedChecks {
    fn id(&self) -> &'static str {
        "learned_check"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::learned::check(ctx.ir(), ctx.facts)
    }
}

/// Functions whose control flow has outgrown review (hygiene tier).
struct FunctionComplexity;
impl NonDataflowCheck for FunctionComplexity {
    fn id(&self) -> &'static str {
        "function_complexity"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Function
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        let max = ctx
            .facts
            .max_complexity
            .unwrap_or(super::health::MAX_COMPLEXITY);
        super::health::check_with_limit(ctx.ir(), max)
    }
}

/// Allowlist definitions that are too weak to contain a hostile URL.
/// Program-scoped: correlates the definition with its call sites.
struct AllowlistDefinitions;
impl NonDataflowCheck for AllowlistDefinitions {
    fn id(&self) -> &'static str {
        "guard_bypass_definitions"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Program
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::guard_bypass::check_allowlist_definitions(ctx.irs, ctx.facts)
    }
}

/// Co-occurrence / guard / argument policies (built-in and bundle-learned
/// `PolicyFact`s). Program-scoped: module-scope requirements may be
/// satisfied by any function in the scanned set.
struct Policies;
impl NonDataflowCheck for Policies {
    fn id(&self) -> &'static str {
        "policy"
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Program
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
        super::policy::check_program_scoped(ctx.irs, ctx.facts, ctx.pkg_scope)
    }
}

/// The default check set, in run order.
///
/// Function-scoped checks are listed in the order the driver used to chain
/// them per function; program-scoped checks are listed first because they
/// run once, before any per-function pass.
pub(crate) fn default_registry() -> CheckRegistry {
    static CHECKS: &[&dyn NonDataflowCheck] = &[
        &AllowlistDefinitions,
        &Policies,
        &WeakHash,
        &GuardBypass,
        &AuthzObjects,
        &HttpBoundary,
        &CredentialLeak,
        &SchemaPolicy,
        &UseAfterFree,
        &OutOfBounds,
        &IntegerOverflow,
        &MemoryLeak,
        &LearnedChecks,
        &FunctionComplexity,
    ];
    CheckRegistry { checks: CHECKS }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_hash::FxHashSet;

    /// Ids identify classes: two checks sharing one would make per-class
    /// stats and gating ambiguous.
    #[test]
    fn ids_are_unique_and_non_empty() {
        let registry = default_registry();
        let mut seen: FxHashSet<&'static str> = FxHashSet::default();
        for check in registry.checks() {
            let id = check.id();
            assert!(!id.is_empty(), "check id must not be empty");
            assert!(seen.insert(id), "duplicate check id: {id}");
        }
    }

    /// The driver has two passes; a registry missing either scope silently
    /// drops that whole class of findings.
    #[test]
    fn registry_covers_both_scopes() {
        let registry = default_registry();
        assert!(
            registry.checks().any(|c| c.scope() == CheckScope::Program),
            "no program-scoped check registered"
        );
        assert!(
            registry.checks().any(|c| c.scope() == CheckScope::Function),
            "no function-scoped check registered"
        );
    }

    /// Pins the composition: adding a check class is a deliberate edit to
    /// `default_registry`, not an accident.
    #[test]
    fn default_registry_has_expected_size() {
        assert_eq!(default_registry().len(), 14);
        assert!(!default_registry().is_empty());
    }

    /// A function-scoped check must never be handed a context without a
    /// subject; the accessor fails loudly rather than scanning `None`.
    #[test]
    #[should_panic(expected = "function-scoped check ran without a current function")]
    fn ir_accessor_requires_a_current_function() {
        let irs: Vec<&FunctionIR> = Vec::new();
        let facts = FactTable::default();
        let summaries = MemorySummaryRegistry::default();
        let ctx = CheckContext {
            irs: &irs,
            current: None,
            prog: None,
            facts: &facts,
            pkg_scope: None,
            summaries: &summaries,
        };
        let _ = ctx.ir();
    }

    struct PanickingFunctionCheck;
    impl NonDataflowCheck for PanickingFunctionCheck {
        fn id(&self) -> &'static str {
            "panicking_check"
        }
        fn scope(&self) -> CheckScope {
            CheckScope::Function
        }
        fn run(&self, _ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
            panic!("intentional check panic");
        }
    }

    struct HealthyFunctionCheck;
    impl NonDataflowCheck for HealthyFunctionCheck {
        fn id(&self) -> &'static str {
            "healthy_check"
        }
        fn scope(&self) -> CheckScope {
            CheckScope::Function
        }
        fn run(&self, ctx: &CheckContext<'_>) -> Vec<CheckerFinding> {
            vec![CheckerFinding {
                function: ctx.ir().name.clone(),
                rule: "HEALTHY_RULE".into(),
                message: "all good".into(),
                params: Vec::new(),
                span: None,
                severity: "warning".into(),
                provenance: crate::analysis::taint::facts::Provenance::Spec,
            }]
        }
    }

    #[test]
    fn check_failure_is_isolated_and_recorded() {
        static PANICKING: PanickingFunctionCheck = PanickingFunctionCheck;
        static HEALTHY: HealthyFunctionCheck = HealthyFunctionCheck;
        static CHECKS: &[&'static dyn NonDataflowCheck] = &[&PANICKING, &HEALTHY];

        let registry = CheckRegistry::from_slice(CHECKS);
        let ir = FunctionIR::new("target_fn".into());
        let irs = vec![&ir];
        let facts = FactTable::default();

        let (findings, telemetry) = crate::checks::check_all_with_registry_and_telemetry(
            &registry, irs, &facts, None, None,
        );

        // Healthy check finding should still be emitted:
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "HEALTHY_RULE");

        // Telemetry should record both checks, panicking check having Panicked outcome:
        assert_eq!(telemetry.len(), 2);
        let panic_tel = telemetry
            .iter()
            .find(|t| t.id == "panicking_check")
            .unwrap();
        match &panic_tel.outcome {
            crate::telemetry::CheckOutcome::Panicked(msg) => {
                assert!(msg.contains("intentional check panic"));
            }
            _ => panic!("expected Panicked outcome"),
        }
        let healthy_tel = telemetry.iter().find(|t| t.id == "healthy_check").unwrap();
        assert!(matches!(
            healthy_tel.outcome,
            crate::telemetry::CheckOutcome::Ok
        ));
        assert_eq!(healthy_tel.findings, 1);
    }
}
