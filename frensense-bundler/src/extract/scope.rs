// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The call names a candidate is about.

use super::candidate::Candidate;

/// Every call name the candidate's fact depends on: its trigger, its guard,
/// or the calls its requirements mention. A family whose variants never call
/// any of them cannot change its separation under the fact.
///
/// Empty means "no named call" (the integer-overflow prover rule fires on
/// allocation shapes), so every family has to be re-checked for regression.
pub(super) fn candidate_calls(cand: &Candidate) -> Vec<&str> {
    match cand {
        Candidate::Sink { call, .. } => vec![call.as_str()],
        Candidate::Source { pattern, .. } => vec![pattern.as_str()],
        Candidate::Propagator { call, .. } => vec![call.as_str()],
        Candidate::Sanitizer { call, .. } => vec![call.as_str()],
        Candidate::Check {
            call, unless_guard, ..
        } => match unless_guard {
            Some(g) => vec![call.as_str(), g.as_str()],
            None => vec![call.as_str()],
        },
        // Trigger plus every requirement's call names: a family whose
        // variants never touch any of them cannot change separation.
        Candidate::Policy { call, require, .. } => {
            let mut calls = vec![call.as_str()];
            for req in require {
                for name in req.call_names() {
                    if !calls.contains(&name) {
                        calls.push(name);
                    }
                }
            }
            calls
        }
        Candidate::MemoryContract { name, .. } => vec![name.as_str()],
        Candidate::WeakCrypto { fact } => vec![fact.call.as_str()],
        Candidate::GuardBypass { fact } => {
            let mut calls = Vec::new();
            for c in &fact.containment_callees {
                calls.push(c.as_str());
            }
            for s in &fact.credential_sinks {
                calls.push(s.as_str());
            }
            calls
        }
        Candidate::SchemaPolicy { fact } => {
            let mut calls = Vec::new();
            for b in &fact.builders {
                calls.push(b.as_str());
            }
            for e in &fact.enforcers {
                calls.push(e.as_str());
            }
            for k in &fact.bound_keywords {
                calls.push(k.as_str());
            }
            calls
        }
        // The prover rule fires on allocation shapes, not a named call:
        // empty = always relevant, every family re-checked for
        // regression under this fact.
        Candidate::IntegerOverflowRule { .. } => Vec::new(),
    }
}
