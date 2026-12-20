// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::{FactTable, WeakCryptoFact};
use frensense_engine::checks::memory_summary::MemorySummaryRegistry;

use super::call_analysis::collect_calls;
use super::candidate::Candidate;
use super::family::Family;
use super::gate::{alerts, scan_variant};
mod idor;
mod non_dataflow;
mod policy;
mod source;
mod taint;

/// Propose candidate facts for one family from the pos/neg delta.
///
/// Signal extraction per family:
/// * If positives alert and negatives don't under the built-in table, the
///   family *confirms* current handling (no new fact needed).
/// * If positives do NOT alert (a real flow the engine missed), look for
///   calls in positives that the built-in table doesn't know -> propose them
///   as sinks (all-args; the replay gate validates).
/// * If negatives contain guard/transform calls between the source and the
///   sink that positives lack -> propose sanitizer facts.
pub fn propose(family: &Family, config: &TaintConfig, builtin: &FactTable) -> Vec<Candidate> {
    propose_with_trace(family, config, builtin).0
}

/// [`propose`] plus one human-readable note per decision: which branch the
/// delta took, why a call was NOT proposed (already known to a built-in
/// table, filtered as noise, positive already alerts so the sink path is
/// closed), and which candidates were produced.
///
/// The bundler prints these under `FXDBG` and stores them in the learn
/// report (`FXREPORT=<path>`), so a family that teaches nothing can say why
/// instead of the pipeline staying silent about it.
pub fn propose_with_trace(
    family: &Family,
    config: &TaintConfig,
    builtin: &FactTable,
) -> (Vec<Candidate>, Vec<String>) {
    let mut notes: Vec<String> = Vec::new();
    let mut candidates = Vec::new();
    // Author-declared discriminators (`require-arg-key:` metadata): when
    // present, automatic guard/co-occurrence synthesis must not also mint
    // requirements for the same family - the author stated the intent.
    let meta_explicit = !family.metadata.require_arg_keys.is_empty();
    // Policies are authored, never inferred. A family may only teach a
    // Check/Policy fact when it explicitly declared one (`policy: authored`,
    // `check-call:`, `guard:` or `require-arg-key:`). Delta inference of
    // policies is what produced the junk `policy_choice` / `policy_range`
    // facts; it is disabled here at the source.
    let policy_authored = family.metadata.policy_authored
        || family.declared_check_call.is_some()
        || !family.metadata.guards.is_empty()
        || !family.metadata.require_arg_keys.is_empty();

    let pos_irs = lower_variant(&family.positives, builtin);
    let neg_irs = lower_variant(&family.negatives, builtin);

    // Memory allocation / deallocation wrapper discovery from corpus examples:
    let family_irs: Vec<_> = pos_irs.iter().chain(&neg_irs).collect();
    if !family_irs.is_empty() {
        let summaries =
            MemorySummaryRegistry::from_facts(builtin).infer_program_summaries_into(&family_irs);
        for (name, summary) in summaries.summaries {
            if crate::format::is_pack_memory_builtin(&name) {
                continue;
            }
            if summary.returns_fresh || !summary.consumes_params.is_empty() {
                candidates.push(Candidate::MemoryContract {
                    name,
                    returns_fresh: summary.returns_fresh,
                    return_capacity: summary.return_capacity,
                    consumes_params: summary.consumes_params,
                });
            }
        }
    }

    // Corpus-declared allocation-size overflow rule: the positive's
    // `[frensense]` block names the prover rule this family teaches
    // (`check-rule:`), so propose it regardless of the taint delta - the
    // replay gate still validates pos/neg separation before publishing.
    if let Some(rule) = &family.metadata.check_rule {
        candidates.push(Candidate::IntegerOverflowRule {
            rule: rule.clone(),
            wrap_threshold: family.metadata.wrap_max.unwrap_or(u64::MAX as u128),
            severity: family
                .metadata
                .severity
                .as_deref()
                .unwrap_or("critical")
                .to_ascii_lowercase(),
            message: family
                .metadata
                .observation
                .clone()
                .unwrap_or_else(|| "Integer overflow in allocation size".to_string()),
            unbounded_product: family.metadata.unbounded_product,
        });
    }

    let pos = scan_variant(&family.positives, config, builtin);
    let neg = scan_variant(&family.negatives, config, builtin);
    let pos_alerts = alerts(&pos);
    let neg_alerts = alerts(&neg);

    // IDOR is an absence rule: a positive with no ownership proof and a
    // negative that proves one carry no taint delta, so the finder proposal
    // reads the twin pair before the taint branches narrow on separation.
    let (idor_candidates, idor_notes) = idor::propose(family, builtin, &pos_irs, &neg_irs);
    candidates.extend(idor_candidates);
    notes.extend(idor_notes);

    if pos_alerts && !neg_alerts {
        // Taint flow already separates. Return any memory contracts discovered.
        notes.push(
            "positive alerts and the negative stays silent under the built-in tables: \
             the family already separates, so no sink/sanitizer fact is needed"
                .to_string(),
        );
        return (candidates, notes);
    }
    notes.push(format!(
        "delta under built-in tables: positive_alerts={pos_alerts} \
         negative_alerts={neg_alerts} (family does not separate)"
    ));

    let pos_calls = collect_calls(&family.positives, Some(builtin));
    let neg_calls = collect_calls(&family.negatives, Some(builtin));
    let (taint_candidates, taint_notes) =
        taint::propose(family, config, builtin, &pos_calls, &neg_calls, pos_alerts);
    candidates.extend(taint_candidates);
    notes.extend(taint_notes);

    candidates.extend(policy::trigger_candidates(
        family,
        builtin,
        &pos_calls,
        &neg_calls,
        policy_authored,
        meta_explicit,
    ));

    let (source_candidates, source_notes) = source::propose(family, builtin, pos_alerts, &pos_irs);
    candidates.extend(source_candidates);
    notes.extend(source_notes);

    candidates.extend(policy::argument_candidates(
        family,
        &pos_irs,
        &neg_irs,
        policy_authored,
    ));

    // Weak crypto: taught only from a call the family declares
    // (`[frensense] weak-call:`), or from a selector literal above.
    //
    // The call's name is not evidence. `acme_crypto.fast_hash(blob)` is a
    // cache key, and publishing `fast_hash` as weak cryptography from the
    // substring "hash" reported every benign use of it. The algorithm lives in
    // the family's knowledge or in a literal selector, never in the identifier.
    for call in &family.metadata.weak_calls {
        let present = pos_calls
            .keys()
            .any(|c| c == call || c.rsplit('.').next() == Some(call.as_str()));
        if !present {
            notes.push(format!(
                "weak-crypto `{call}` not proposed: declared, but no positive calls it"
            ));
            continue;
        }
        notes.push(format!(
            "weak-crypto candidate: `{call}` (declared by `weak-call:`)"
        ));
        candidates.push(Candidate::WeakCrypto {
            fact: WeakCryptoFact {
                rule_id: format!("learned_weak_crypto_{call}"),
                call: call.clone(),
                selector_slot: None,
                weak_selectors: vec![],
                severity: family
                    .metadata
                    .severity
                    .as_deref()
                    .unwrap_or("warning")
                    .to_ascii_lowercase(),
                message: family
                    .metadata
                    .observation
                    .clone()
                    .unwrap_or_else(|| format!("Weak cryptography call `{call}`")),
                language: family.language().map(str::to_string),
            },
        });
    }

    candidates.extend(non_dataflow::propose(&pos_irs, &neg_irs));

    // Coincidental-Guard Rejection: a fact must prove its suppression.
    // Every proposed guard must discriminate the negatives in at least one
    // variant, via one of three shapes shared with the scanner's guard
    // model:
    // 1. dataflow: the guard's value feeds the trigger call's arguments
    //    (def-use through assign/cast/store chains),
    // 2. control: the guard's value gates the branch condition the trigger
    //    executes under, or the guard CALL itself dominates the trigger
    //    call (bare `guard(x);` before the call site - the scanner's
    //    `guard_executes_before` accepts exactly these),
    // 3. decorator: the negative lowers the guard as an entry decorator
    //    (`@guard(...)` / `#[guard]`), which dominates the whole body.
    // A guard merely present somewhere in the negative (the
    // `GuardCall { call: "Date" }` coincidence class, learned from a twin
    // that happened to call `new Date()` inside its where clause) does not
    // discriminate anything about the trigger and is rejected; guards
    // nested inside the trigger's own argument lowering are excluded by
    // span containment. Families that lose their only discriminator
    // publish nothing, which is loud (the family stops teaching) instead
    // of silently wrong.
    candidates.retain(|c| match candidate_guard(c) {
        Some((trigger, guard)) => {
            let gseg = guard.rsplit('.').next().unwrap_or(guard.as_str());
            let tseg = trigger.rsplit('.').next().unwrap_or(trigger.as_str());
            let dataflow = guard_feeds_trigger_args(&neg_irs, gseg, tseg);
            let dominant = neg_irs
                .iter()
                .any(|ir| {
                    frensense_engine::checks::policy::guard_dominates_trigger_call(
                        ir, gseg, tseg,
                    )
                });
            let decorator = neg_irs
                .iter()
                .any(|ir| {
                    ir.entry_guards
                        .iter()
                        .any(|g| g.rsplit('.').next().unwrap_or(g) == gseg)
                });
            let grounded = dataflow || dominant || decorator;
            if !grounded {
                notes.push(format!(
                    "guard `{guard}` rejected: does not feed `{trigger}` arguments in any negative (coincidental guard)"
                ));
            }
            grounded
        }
        None => true,
    });

    notes.push(format!(
        "proposed {} candidate(s): {}",
        candidates.len(),
        candidate_keys(&candidates)
    ));
    (candidates, notes)
}

mod helpers;

use helpers::*;

pub(crate) use helpers::normalize_pkg;
