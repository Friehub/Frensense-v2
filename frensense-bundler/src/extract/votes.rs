// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The vote map a proposal pass fills: one entry per fact, its support, its
//! voting families and its independent shape cells.

use super::*;

/// One fact's votes: the candidate, how many families support it, which
/// families voted and the distinct shape cells (independent witnesses).
pub(super) type VoteEntry = (
    Candidate,
    u32,
    Vec<String>,
    std::collections::BTreeSet<String>,
);

/// Enter author-declared facts (`facts.txt`) into the vote map. A declared
/// fact is only a hypothesis: the replay gate still has to prove it.
pub(super) fn add_declared(
    families: &[Family],
    declared: &[(String, Candidate)],
    votes: &mut FxHashMap<String, VoteEntry>,
) {
    // it, and it enters the same vote map as a proposed candidate. It is
    // still only a hypothesis - the replay gate below decides, exactly as it
    // does for a fact the delta derived.
    for (fam_id, cand) in declared {
        let Some(family) = families.iter().find(|f| &f.id == fam_id) else {
            eprintln!(
                "[facts] declared fact for unknown family `{fam_id}`: {} ignored",
                vote_key(cand)
            );
            continue;
        };
        // A declared sink states its slots; its role and label still come
        // from the class the family declares, exactly as a mined sink does -
        // the file says what the call is, the family says how it is reported.
        let cand = match cand {
            Candidate::Sink {
                call,
                package,
                dangerous,
                binding_args_safe,
                ..
            } => {
                let (role, label) = sink_role_for_metadata(&family.metadata)
                    .unwrap_or_else(|| ("other".to_string(), None));
                Candidate::Sink {
                    call: call.clone(),
                    package: package.clone(),
                    dangerous: dangerous.clone(),
                    role,
                    label,
                    binding_args_safe: *binding_args_safe,
                }
            }
            other => other.clone(),
        };
        let key = vote_key(&cand);
        let cell = shape::family_cell(family);
        let entry = votes.entry(key).or_insert_with(|| {
            (
                cand.clone(),
                0,
                Vec::new(),
                std::collections::BTreeSet::new(),
            )
        });
        entry.1 += 1;
        if !entry.2.contains(fam_id) {
            entry.2.push(fam_id.clone());
        }
        entry.3.insert(cell.id.clone());
    }
}
