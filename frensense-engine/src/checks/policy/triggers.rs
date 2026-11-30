// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Which call sites a policy's trigger selects, and where a guard sits.
use crate::analysis::taint::facts::PolicyScope;
use crate::ir::control::DomSets;
use crate::ir::function::{BlockId, FunctionIR, Instruction, Operand};
use rustc_hash::FxHashMap;

/// A taught callable matches a written callee in one of two modes:
///
/// - bare fact (`issue_refund`): matched by the callee's last segment, the
///   dominant learned-check rule that every sink vocabulary shares;
/// - qualified fact (`payments.issue_refund`, `storage::ops::wipe_volume`):
///   matched through the full dotted tail against the callee's written
///   path, so a trigger pinned to one member no longer collides with an
///   unrelated object that happens to share the verb
///   (`billing.issue_refund` stays silent for a `payments.issue_refund`
///   policy).
///
/// Presence-level requirements only see bare segment lists (see
/// `call_segments`), so they keep bare matching; this narrowing applies
/// exactly where instruction-letter callee paths are available.
#[inline]
pub(super) fn callee_matches(taught: &str, written: &str) -> bool {
    if !taught.contains('.') && !taught.contains("::") {
        let seg = crate::checks::last_segment(written);
        // A decorated mirror of the taught operation: a `extractAllTo`
        // trigger also governs `extractAllToAsync`, the same call in its
        // promise form.
        return seg == taught
            || crate::analysis::taint::facts::mirror_call_base(seg) == Some(taught);
    }
    let norm = |s: &str| -> String { s.replace("::", ".") };
    let t = norm(taught);
    let w = norm(written);
    if w == t {
        return true;
    }
    let mut dotted_tail = String::with_capacity(t.len() + 1);
    dotted_tail.push('.');
    dotted_tail.push_str(&t);
    w.ends_with(dotted_tail.as_str())
}

/// Every call instruction in `ir` whose callee's last segment is `seg`,
/// as (bid, instr index, args, keyword names, span) tuples. The index
/// orders same-block guard/trigger pairs; `keyword names` is parallel to
/// `args` and may be shorter (missing entry = positional).
pub(super) type TriggerSite<'a> = (
    BlockId,
    usize,
    &'a [Operand],
    &'a [String],
    Option<(usize, usize)>,
);

pub(super) fn trigger_sites<'a>(
    ir: &'a FunctionIR,
    seg: &str,
    aliases: Option<&FxHashMap<String, String>>,
) -> Vec<TriggerSite<'a>> {
    let mut out = Vec::new();
    for (&bid, block) in &ir.blocks {
        for (idx, instr) in block.instructions.iter().enumerate() {
            // Written callee path: static calls carry their full path
            // (Rust `storage::ops::wipe_volume`); member calls are
            // reconstructed from the receiver chain (`payments.x` ->
            // `payments.x`), so qualified facts can match the exact
            // member instead of every object sharing the bare verb.
            let name = match instr {
                Instruction::CallStatic { func, .. } => func.clone(),
                Instruction::CallVirtual {
                    method, receiver, ..
                } => crate::analysis::forward::receiver_call_path(ir, receiver, method),
                _ => continue,
            };
            // The callee's bare last segment, or an import alias resolving
            // to `seg` (`refund` -> `issue_refund`), counts as the trigger.
            // A qualified taught name matches the written callee path
            // instead of the bare verb (see `callee_matches`).
            let matches = callee_matches(seg, &name)
                || aliases.is_some_and(|m| {
                    m.get(crate::checks::last_segment(&name))
                        .is_some_and(|sym| callee_matches(seg, sym))
                });
            if !matches {
                continue;
            }
            let (args, arg_names) = call_args(instr).unwrap_or((&[], &[]));
            out.push((bid, idx, args, arg_names, ir.instr_span(instr)));
        }
    }
    out
}

/// A call instruction's argument list and its parallel keyword names, for
/// site indexing outside the match arm that already destructures it. The
/// name slice may be shorter than the argument slice; a missing entry is a
/// positional argument.
pub(super) fn call_args(instr: &Instruction) -> Option<(&[Operand], &[String])> {
    match instr {
        Instruction::CallStatic {
            args, arg_names, ..
        } => Some((args.as_slice(), arg_names.as_slice())),
        Instruction::CallVirtual {
            args, arg_names, ..
        } => Some((args.as_slice(), arg_names.as_slice())),
        _ => None,
    }
}

/// The segment set a requirement is evaluated against.
pub(super) fn scope_segs<'a>(
    scope: PolicyScope,
    fn_segs: &'a [String],
    module_segs: &'a [String],
) -> &'a [String] {
    match scope {
        PolicyScope::Function => fn_segs,
        PolicyScope::Module => module_segs,
    }
}

/// True when some call to `seg` provably executes before the trigger:
/// its block dominates the trigger's block, or both share a block with the
/// guard at a lower instruction index. Falls back to mere presence when no
/// dominance information was computed (caller contract: function-scoped
/// guard/require requirements always pass one).
pub(super) fn guard_executes_before(
    ir: &FunctionIR,
    seg: &str,
    trigger_block: BlockId,
    trigger_idx: usize,
    doms: Option<&DomSets>,
) -> bool {
    let mut sites: Vec<(BlockId, usize)> = Vec::new();
    for (&bid, block) in &ir.blocks {
        for (idx, instr) in block.instructions.iter().enumerate() {
            let matched = match instr {
                Instruction::CallStatic { func, .. } => callee_matches(seg, func),
                Instruction::CallVirtual {
                    method, receiver, ..
                } => {
                    let path = crate::analysis::forward::receiver_call_path(ir, receiver, method);
                    callee_matches(seg, &path)
                }
                _ => false,
            };
            if matched {
                sites.push((bid, idx));
            }
        }
    }
    if sites.is_empty() {
        return false;
    }
    let Some(doms) = doms else {
        return true;
    };
    sites.iter().any(|&(gb, gi)| {
        if gb == trigger_block {
            gi < trigger_idx
        } else {
            doms.get(&trigger_block).is_some_and(|d| d.contains(&gb))
        }
    })
}
