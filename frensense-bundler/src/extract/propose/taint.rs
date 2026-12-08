// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use std::collections::BTreeSet;

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;

use super::super::call_analysis::CallShape;
use super::super::noise::looks_taint_relevant;
use super::helpers::{narrow_sink, package_for_call, sink_with_slots};
use super::{Candidate, Family};

pub(super) fn propose(
    family: &Family,
    config: &TaintConfig,
    builtin: &FactTable,
    pos_calls: &rustc_hash::FxHashMap<String, CallShape>,
    neg_calls: &rustc_hash::FxHashMap<String, CallShape>,
    positive_alerts: bool,
) -> (Vec<Candidate>, Vec<String>) {
    let mut candidates = Vec::new();
    let mut notes = Vec::new();

    propose_sanitizers(
        family,
        builtin,
        pos_calls,
        neg_calls,
        &mut candidates,
        &mut notes,
    );
    declare_calls(family, builtin, &mut candidates, &mut notes);

    if positive_alerts {
        notes.push(
            "unknown-call sink proposals skipped: they require a silent positive, and this \
             positive already alerts"
                .to_string(),
        );
        return (candidates, notes);
    }
    for call in pos_calls.keys() {
        if builtin.sink_signature(call).is_some() {
            notes.push(format!(
                "sink `{call}` not proposed: the built-in table already treats it as a sink, \
                 so it cannot be the reason the positive stays silent"
            ));
            continue;
        }
        if builtin.sanitizer_fact(call).is_some() {
            notes.push(format!(
                "sink `{call}` not proposed: the built-in table treats it as a sanitizer"
            ));
            continue;
        }
        if !looks_taint_relevant(call) {
            notes.push(format!(
                "sink `{call}` not proposed: filtered as non-taint-relevant"
            ));
            continue;
        }
        if candidates
            .iter()
            .any(|candidate| matches!(candidate, Candidate::Sanitizer { call: name, .. } if name == call))
        {
            notes.push(format!(
                "sink `{call}` not proposed: already proposed as a sanitizer for this family"
            ));
            continue;
        }

        let package = package_for_call(family, call, false);
        notes.push(format!(
            "sink candidate: `{call}` (unknown to every built-in table)"
        ));
        let (role, label) = super::super::sink_role_for_metadata(&family.metadata)
            .unwrap_or_else(|| ("other".to_string(), None));
        let base = Candidate::Sink {
            call: call.clone(),
            package,
            dangerous: BTreeSet::new(),
            role,
            label,
            binding_args_safe: false,
        };
        let (dangerous, binding_args_safe) = narrow_sink(family, config, builtin, &base);
        let candidate = sink_with_slots(&base, dangerous, binding_args_safe);
        notes.push(format!(
            "sink candidate `{call}`: dangerous slots {}, binding-safe={binding_args_safe}",
            match &candidate {
                Candidate::Sink { dangerous, .. } if dangerous.is_empty() =>
                    "all (no slot separated on its own)".to_string(),
                Candidate::Sink { dangerous, .. } => dangerous
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                _ => String::new(),
            }
        ));
        candidates.push(candidate);
    }
    (candidates, notes)
}

/// A call only the negatives make is a sanitizer candidate: it is the one thing
/// the negative does that the positive does not, which is what "this call makes
/// the value safe" looks like from the outside.
fn propose_sanitizers(
    family: &Family,
    builtin: &FactTable,
    pos_calls: &rustc_hash::FxHashMap<String, CallShape>,
    neg_calls: &rustc_hash::FxHashMap<String, CallShape>,
    candidates: &mut Vec<Candidate>,
    notes: &mut Vec<String>,
) {
    for (call, shape) in neg_calls {
        if pos_calls.contains_key(call) {
            notes.push(format!(
                "sanitizer `{call}` not proposed: the positives call it too, so it is not a difference"
            ));
            continue;
        }
        if builtin.sanitizer_fact(call).is_some() {
            notes.push(format!(
                "sanitizer `{call}` not proposed: already a built-in sanitizer"
            ));
            continue;
        }
        if !looks_taint_relevant(call) {
            notes.push(format!(
                "sanitizer `{call}` not proposed: filtered as non-taint-relevant"
            ));
            continue;
        }
        notes.push(format!(
            "sanitizer candidate: `{call}` ({}), present only in negatives",
            if *shape == CallShape::Predicate {
                "predicate-style"
            } else {
                "transform"
            }
        ));
        candidates.push(Candidate::Sanitizer {
            call: call.clone(),
            package: package_for_call(family, call, true),
            guard: *shape == CallShape::Predicate,
            classes: family.metadata.class.iter().cloned().collect(),
            family: Some(family.id.clone()),
        });
    }
}

/// Sources and propagators the family declares in its metadata are proposals by
/// definition: the corpus author already named them, so the engine's silence is
/// the thing being taught.
fn declare_calls(
    family: &Family,
    builtin: &FactTable,
    candidates: &mut Vec<Candidate>,
    notes: &mut Vec<String>,
) {
    for pattern in &family.metadata.sources {
        if builtin.source_patterns().any(|known| known == pattern) {
            notes.push(format!(
                "source `{pattern}` not proposed: already a built-in source"
            ));
            continue;
        }
        notes.push(format!(
            "source candidate: `{pattern}` (declared by `source:`)"
        ));
        candidates.push(Candidate::Source {
            pattern: pattern.clone(),
            package: package_for_call(family, pattern, false),
        });
    }
    for (call, slots) in &family.metadata.propagators {
        notes.push(format!(
            "propagator candidate: `{call}` slots {} (declared by `propagator:`)",
            if slots.is_empty() {
                "(none: not a barrier)".to_string()
            } else {
                slots
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            }
        ));
        candidates.push(Candidate::Propagator {
            call: call.clone(),
            input_args: slots.clone(),
            preserves_taint: true,
        });
    }
}
