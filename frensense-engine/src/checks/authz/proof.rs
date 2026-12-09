// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `mod.rs` to keep that module readable.

use super::*;

/// Fold a branch condition to its comparison: follows `!`, assignments and
/// casts, and reports the operator with polarity applied (a negated `==`
/// becomes `!=`).
pub(super) fn comparison_of(
    index: &FnIndex<'_>,
    cond: &Operand,
) -> Option<(String, Operand, Operand)> {
    let mut op = cond.clone();
    let mut negated = false;
    for _ in 0..MAX_HOPS {
        let Operand::Var(v) = op else { return None };
        match index.instrs.get(&v)? {
            Instruction::UnaryOp { op: tok, src, .. } if tok == "!" => {
                negated = !negated;
                op = src.clone();
            }
            Instruction::BinaryOp {
                op: tok, lhs, rhs, ..
            } if is_equality(tok) || is_inequality(tok) => {
                let folded = if negated {
                    if is_equality(tok) {
                        "!=".to_string()
                    } else {
                        "==".to_string()
                    }
                } else {
                    tok.clone()
                };
                return Some((folded, lhs.clone(), rhs.clone()));
            }
            Instruction::Assign {
                src: Operand::Var(v2),
                ..
            }
            | Instruction::Cast {
                src: Operand::Var(v2),
                ..
            } => op = Operand::Var(*v2),
            _ => return None,
        }
    }
    None
}
pub(super) fn side_of(index: &FnIndex<'_>, operand: &Operand, facts: &FactTable) -> Side {
    let Operand::Var(v) = operand else {
        return Side::Server;
    };
    if index.is_principal(*v, facts) {
        return Side::Principal;
    }
    // Owner before request: `filter(id=...)` makes the *record* derive from
    // request data too, but `record.owner_id` is still the record's owner
    // field. `owner_field_of` requires a call-result base, so a request-carried
    // `req.params.userId` does not qualify.
    if let Some(field) = index.owner_field_of(*v, facts) {
        return Side::Owner(field);
    }
    if index.param_derived(*v) {
        return Side::Request;
    }
    Side::Server
}
/// Prove that the record loaded into `loaded` is only used under an
/// ownership proof.
pub(super) fn prove(
    index: &FnIndex<'_>,
    facts: &FactTable,
    operands: &[(Operand, Option<&str>)],
    loaded: &FxHashSet<VarId>,
    loaded_at: (BlockId, usize),
    doms: &FxHashMap<BlockId, FxHashSet<BlockId>>,
) -> Proof {
    // Scoped: the query itself carries the owner binding.
    for (op, _) in operands {
        if let Operand::Var(v) = op {
            if index.is_principal(*v, facts) {
                continue;
            }
            if index.scoped_owner(*v, facts).is_some() {
                return Proof::Proven;
            }
        }
    }

    let mut aliases: FxHashSet<VarId> = FxHashSet::default();
    for v in loaded {
        aliases.extend(index.alias_set(*v));
    }
    let uses = index.uses_of(&aliases, loaded_at);
    if uses.is_empty() {
        // The record is never read: nothing is exposed, so there is no
        // access-control claim to prove.
        return Proof::Proven;
    }

    let mut contradiction: Option<String> = None;
    for (guard, block) in &index.ir.blocks {
        let Terminator::Branch {
            cond,
            true_block,
            false_block,
        } = &block.terminator
        else {
            continue;
        };
        let Some((op, lhs, rhs)) = comparison_of(index, cond) else {
            continue;
        };
        let (ls, rs) = (side_of(index, &lhs, facts), side_of(index, &rhs, facts));
        let (owner, other_is_true) = match (&ls, &rs) {
            (Side::Owner(f), Side::Principal) | (Side::Owner(f), Side::Server) => {
                (f.clone(), is_inequality(&op))
            }
            (Side::Principal, Side::Owner(f)) | (Side::Server, Side::Owner(f)) => {
                (f.clone(), is_inequality(&op))
            }
            (Side::Owner(f), Side::Request) | (Side::Request, Side::Owner(f)) => {
                if contradiction.is_none()
                    && every_use_behind(
                        index,
                        doms,
                        *guard,
                        *true_block,
                        *false_block,
                        is_inequality(&op),
                        &uses,
                    )
                {
                    contradiction = Some(f.clone());
                }
                continue;
            }
            _ => continue,
        };
        let _ = owner;
        if every_use_behind(
            index,
            doms,
            *guard,
            *true_block,
            *false_block,
            other_is_true,
            &uses,
        ) {
            return Proof::Proven;
        }
    }
    match contradiction {
        Some(field) => Proof::AgainstRequest(field),
        None => Proof::None,
    }
}
pub(super) fn every_use_behind(
    index: &FnIndex<'_>,
    doms: &FxHashMap<BlockId, FxHashSet<BlockId>>,
    guard: BlockId,
    true_block: BlockId,
    false_block: BlockId,
    other_is_true: bool,
    uses: &FxHashSet<BlockId>,
) -> bool {
    let (authorized, reject) = if other_is_true {
        (false_block, true_block)
    } else {
        (true_block, false_block)
    };
    if authorized == reject {
        return false;
    }
    uses.iter().all(|use_block| {
        // The guard's own reads are the check, not a use of the record.
        if *use_block == guard {
            return true;
        }
        if can_reach(index.ir, reject, *use_block) {
            return false;
        }
        authorized == *use_block
            || doms
                .get(use_block)
                .is_some_and(|d| d.contains(&guard) && d.contains(&authorized))
    })
}
/// The request-supplied key a finder call carries, when it has one.
pub(super) fn request_key(
    index: &FnIndex<'_>,
    facts: &FactTable,
    operands: &[(Operand, Option<&str>)],
) -> Option<String> {
    for (op, name) in operands {
        if let Some(field) = name
            && facts.idor_keys.contains(*field)
            && let Operand::Var(v) = op
            && index.param_derived(*v)
            && !index.is_principal(*v, facts)
        {
            return Some((*field).to_string());
        }
        let Operand::Var(v) = op else { continue };
        if index.is_principal(*v, facts) {
            continue;
        }
        if let Some(field) = index.identity_key_of(*v, facts) {
            return Some(field);
        }
        if index.param_derived(*v) {
            return Some(
                index
                    .dotted
                    .get(v)
                    .cloned()
                    .or_else(|| FnIndex::bare_name(index.ir, *v))
                    .unwrap_or_else(|| "request value".to_string()),
            );
        }
    }
    None
}
