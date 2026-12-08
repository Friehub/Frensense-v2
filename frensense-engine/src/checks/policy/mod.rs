// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Co-occurrence policy checks: the generalized learned-check evaluator.
//!
//! A [`PolicyFact`] poses a question at every trigger call: do the policy's
//! requirements hold in the trigger's scope? A function violating the policy
//! (trigger present, at least one requirement unsatisfied) yields a
//! [`CheckerFinding`]. This complements and operates alongside
//! `LearnedCheckFact` - `unless_guard` is evaluated as a `GuardCall`
//! requirement, `unless_range_check` as a `RangeCheck` - and adds the
//! presence forms (`RequireCall`, `NotCall`) plus a cross-function scope,
//! so bundles can express "privileged action without its audit log",
//! "dangerous call without any of its sanctioned wrappers", or "trigger
//! helper defined in a sibling module still counts as enforcement".

use rustc_hash::FxHashMap;

mod requirements;
mod triggers;

#[cfg(test)]
mod tests;

use super::CheckerFinding;
use super::Provenance;
use super::learned::call_segments;
use crate::analysis::taint::facts::{FactTable, PolicyFact, PolicyRequirement, PolicyScope};
use crate::graph::module::PackageImport;
use crate::ir::control::{self, DomSets};
use crate::ir::function::{FunctionIR, Operand};

use self::requirements::{requirement_evidence, requirement_holds};
use self::triggers::trigger_sites;

pub use self::requirements::guard_dominates_trigger_call;

/// Package-import context for policy scoping: which file each function
/// came from, and which external packages each file imports. Policies
/// carrying `package: Some(pkg)` only fire in functions whose file
/// imports `pkg` (mirrors the sink/source package-scoping model).
#[derive(Debug)]
pub(crate) struct PackageScope<'a> {
    /// Function name -> source file path.
    pub fn_file: &'a FxHashMap<String, String>,
    /// File path -> (local import name -> import record).
    pub file_package_imports: &'a FxHashMap<String, FxHashMap<String, PackageImport>>,
}

impl<'a> PackageScope<'a> {
    /// The import table that applies to `fn_name`, with the single-file fallback.
    pub(crate) fn imports_for(
        &self,
        fn_name: &str,
    ) -> Option<&'a FxHashMap<String, PackageImport>> {
        crate::graph::module::imports_for_function(self.fn_file, self.file_package_imports, fn_name)
    }

    /// Does the file containing `fn_name` import `pkg`?
    ///
    /// Uses the taint engine's single-file fallback
    /// ([`imports_for_function`](crate::graph::module::imports_for_function)).
    pub(crate) fn fn_imports_package(&self, fn_name: &str, pkg: &str) -> bool {
        self.imports_for(fn_name)
            .is_some_and(|m| m.values().any(|i| i.package == pkg))
    }
}

/// Evaluate every policy fact in `facts` over the scanned program.
///
/// Function-scoped policies evaluate per function; module-scoped policies
/// evaluate against the union of all scanned functions (the check pipeline
/// passes one scan's IR set here, which is the module the policy author
/// refers to). Active `learned_checks` participate alongside native policies,
/// ensuring both check representations fire harmoniously.
///
/// ```
/// use frensense_engine::analysis::taint::facts::{FactTable, PolicyFact, PolicyRequirement, PolicyScope};
/// use frensense_engine::checks::policy::check_program;
/// use frensense_engine::checks::Provenance;
/// use frensense_engine::harness::lower_source;
/// use frensense_engine::ir::function::FunctionIR;
///
/// // Rule: a call to `deleteUser` requires an `authorize` call.
/// let mut facts = FactTable::default();
/// facts.policy_facts.push((
///     PolicyFact {
///         package: None,
///         rule: "missing_authorize".into(),
///         when_call: "deleteUser".into(),
///         require: vec![PolicyRequirement::GuardCall { call: "authorize".into() }],
///         scope: PolicyScope::Function,
///         message: String::new(),
///         severity: "warning".into(),
///     },
///     Provenance::Spec,
/// ));
/// let src = "declare function authorize(): void\n\
///            declare function deleteUser(): void\n\
///            function guarded() { authorize(); deleteUser() }\n\
///            function unguarded() { deleteUser() }\n\
///            function guard_after() { deleteUser(); authorize() }\n\
///            function guard_on_one_path(c: boolean) { if (c) { authorize() } deleteUser() }";
/// let fns = lower_source("t.ts", src, "ts").unwrap();
/// let irs: Vec<&FunctionIR> = fns.values().collect();
/// let mut flagged: Vec<String> = check_program(&irs, &facts).into_iter().map(|f| f.function).collect();
/// flagged.sort();
/// // Only a guard that runs before the trigger on every path counts.
/// assert_eq!(flagged, ["guard_after", "guard_on_one_path", "unguarded"]);
/// ```
pub fn check_program(irs: &[&FunctionIR], facts: &FactTable) -> Vec<CheckerFinding> {
    check_program_scoped(irs, facts, None)
}

/// [`check_program`] with package-scope filtering: policies carrying
/// `package: Some(pkg)` only fire in functions whose file imports `pkg`.
/// `scope = None` disables filtering (backward-compatible default).
pub(crate) fn check_program_scoped(
    irs: &[&FunctionIR],
    facts: &FactTable,
    scope: Option<&PackageScope<'_>>,
) -> Vec<CheckerFinding> {
    if facts.learned_checks.is_empty() && facts.policy_facts.is_empty() {
        return Vec::new();
    }

    // Function index by name for stable ordering; segment sets per function
    // (computed once per function, not per trigger).
    let mut segsets: FxHashMap<&str, Vec<String>> = FxHashMap::default();
    for ir in irs {
        segsets.insert(ir.name.as_str(), call_segments(ir));
    }
    // Program-wide segment set for module-scoped requirements: every call
    // segment anywhere PLUS every defined function name (a sibling module
    // that DEFINES the enforcement helper counts as enforcement available;
    // the definition is the strongest evidence a helper is in scope even if
    // this scan never sees its call site).
    let mut module_segs: Vec<String> = segsets.values().flatten().cloned().collect();
    module_segs.extend(irs.iter().map(|ir| ir.name.clone()));
    module_segs.sort();
    module_segs.dedup();

    // Learned checks evaluate alongside native policies (deduped by rule id:
    // a bundle shipping both shapes of the same rule must not fire twice).
    // Each entry keeps its own provenance so findings report the origin.
    let mut native_rules: Vec<&str> = facts
        .policy_facts
        .iter()
        .map(|(p, _)| p.rule.as_str())
        .collect();
    native_rules.sort();
    native_rules.dedup();
    let mut all_policies: Vec<(PolicyFact, Provenance)> = Vec::new();
    all_policies.extend(facts.policy_facts.iter().cloned());
    for (check, prov) in &facts.learned_checks {
        if native_rules.contains(&check.rule.as_str()) {
            continue;
        }
        all_policies.push((PolicyFact::from_legacy(check), *prov));
    }

    let mut findings = Vec::new();
    // Function-scoped import-alias resolution (`from x import A as B`):
    // a Trigger call spelled with the local alias `B` resolves to the
    // original symbol `A`, so a check taught at the shipped name still
    // fires on renamed callers (WI cross-cut: aliasing is callee
    // resolution, engine-side mechanism, no per-language vocabulary).
    let mut alias_maps: FxHashMap<&str, FxHashMap<String, String>> = FxHashMap::default();
    if let Some(scope) = scope {
        for ir in irs {
            let imports = scope.imports_for(ir.name.as_str());
            if let Some(imports) = imports {
                let aliases: FxHashMap<String, String> = imports
                    .iter()
                    .filter_map(|(local, pi)| {
                        pi.symbol
                            .as_deref()
                            .filter(|sym| *sym != local)
                            .map(|sym| (local.to_string(), sym.to_string()))
                    })
                    .collect();
                if !aliases.is_empty() {
                    alias_maps.insert(ir.name.as_str(), aliases);
                }
            }
        }
    }
    // Dominance for function-scoped guard/require presence: cached per
    // function across policies (computed at most once per scanned IR).
    let mut dom_cache: FxHashMap<&str, DomSets> = FxHashMap::default();
    for (policy, policy_provenance) in &all_policies {
        // The FULL taught callee goes into trigger matching: a bare fact
        // matches by last segment, a qualified fact (`payments.issue_refund`)
        // matches the written callee path (see `callee_matches`).
        let trigger_call: &str = &policy.when_call;
        let needs_dom = policy.scope == PolicyScope::Function
            && policy.require.iter().any(|r| {
                matches!(
                    r,
                    PolicyRequirement::GuardCall { .. } | PolicyRequirement::RequireCall { .. }
                )
            });
        for ir in irs {
            let segs = match segsets.get(ir.name.as_str()) {
                Some(s) => s,
                None => continue,
            };
            // Package-scope filter: a policy carrying `package: Some(pkg)`
            // only fires in functions whose file imports `pkg` (mirrors the
            // sink/source package-scoping model). When no scope context is
            // supplied (unit tests, legacy callers) the filter is inert.
            if let (Some(pkg), Some(scope)) = (&policy.package, scope)
                && !scope.fn_imports_package(&ir.name, pkg)
            {
                continue;
            }
            let doms: Option<&DomSets> = if needs_dom {
                let d: &DomSets = dom_cache
                    .entry(ir.name.as_str())
                    .or_insert_with(|| control::dominators(ir));
                Some(d)
            } else {
                None
            };
            let val_info = crate::analysis::value::analyze(ir);
            // Collect every trigger call site in this function with its args.
            for (bid, idx, callee, args, arg_names, span) in trigger_sites(
                ir,
                trigger_call,
                alias_maps.get(ir.name.as_str()),
                policy.package.as_deref(),
                scope.and_then(|scope| scope.imports_for(ir.name.as_str())),
            ) {
                // A requirement violation is the finding, but a
                // presence-only policy (`require` empty) alerts whenever
                // the trigger call occurs at all: the corpus twins proved
                // the call site itself is the vulnerability (the negative
                // avoids the call, not a guard shape around it).
                //
                // Every failed requirement contributes its evidence, not just
                // the first, so the report can say which flag the call got
                // wrong instead of stopping at `finding_kind=policy` (#243).
                // Recording evidence is pure, so evaluation no longer needs
                // to short-circuit.
                let mut evidence: Vec<(&'static str, String)> = Vec::new();
                for req in &policy.require {
                    let holds = requirement_holds(
                        req,
                        ir,
                        bid,
                        idx,
                        doms,
                        &val_info,
                        args,
                        arg_names,
                        segs,
                        &module_segs,
                        policy.scope,
                    );
                    if !holds {
                        requirement_evidence(req, ir, args, arg_names, &val_info, &mut evidence);
                    }
                }
                let satisfied = !policy.require.is_empty() && evidence.is_empty();
                if !satisfied {
                    findings.push(CheckerFinding {
                        function: ir.name.clone(),
                        rule: policy.rule.clone(),
                        message: policy.message.clone(),
                        params: policy_finding_params(
                            &callee,
                            args,
                            ir,
                            &val_info,
                            evidence,
                            policy.cwe(),
                        ),
                        span,
                        severity: policy.severity.clone(),
                        provenance: *policy_provenance,
                    });
                }
            }
        }
    }
    findings
}

/// The structured observation parameters of one policy finding.
///
/// `finding_kind` stays because the reporting layer keys policy tiering on
/// it. Everything else names what the finding is *about*, so no surface has
/// to read `finding_kind=policy` and stop there: the callee as the source
/// spelled it (`response.set_cookie`), the literal target the call names
/// (`"sid"`), the evidence record of each failed requirement, and the rule's
/// CWE. The wording is the consumer's (`frensense-lang`).
fn policy_finding_params(
    callee: &str,
    args: &[Operand],
    ir: &FunctionIR,
    val_info: &crate::analysis::value::ValueInfo,
    evidence: Vec<(&'static str, String)>,
    cwe: Option<&'static str>,
) -> Vec<(&'static str, String)> {
    let mut params = vec![
        ("finding_kind", "policy".to_string()),
        ("policy_call", callee.to_string()),
    ];
    // What the call acts on: its first literal argument (the cookie name,
    // the redirect target). Literals only - a value the engine cannot see is
    // not something to quote back at the reader.
    if let Some(target) = args
        .iter()
        .find_map(|a| requirements::extract_literal_string(a, ir, val_info))
    {
        params.push(("policy_target", target));
    }
    params.extend(evidence);
    if let Some(cwe) = cwe {
        params.push(("cwe", cwe.to_string()));
    }
    params
}
