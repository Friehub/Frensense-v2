// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Evaluating one policy requirement at a trigger site.
use super::triggers::{guard_executes_before, scope_segs};
use crate::analysis::taint::facts::{PolicyRequirement, PolicyScope};
use crate::checks::learned::is_range_guarded;
use crate::ir::control::{self, DomSets};
use crate::ir::function::{BlockId, FunctionIR, Instruction, Operand, VarId, strip_quotes};

/// Does one requirement hold for this trigger site?
#[allow(clippy::too_many_arguments)]
pub(super) fn requirement_holds(
    req: &PolicyRequirement,
    ir: &FunctionIR,
    block: BlockId,
    trigger_idx: usize,
    doms: Option<&DomSets>,
    val_info: &crate::analysis::value::ValueInfo,
    args: &[Operand],
    arg_names: &[String],
    fn_segs: &[String],
    module_segs: &[String],
    scope: PolicyScope,
) -> bool {
    match req {
        PolicyRequirement::GuardCall { call } => {
            // Enforcement by a named helper. Function scope is spatial: the
            // guard must EXECUTE before the trigger on every path (its block
            // dominates the trigger's, or same block with the guard first) -
            // a call that may be skipped enforces nothing. Module scope
            // stays presence (the helper exists somewhere in the module).
            let seg = crate::checks::last_segment(call);
            if is_entry_guarded(ir, seg) {
                return true;
            }
            if scope == PolicyScope::Module {
                module_segs.iter().any(|s| s == seg)
            } else {
                // Spatial matching sees the full taught guard name so a
                // qualified helper matches its member-call sites exactly.
                guard_executes_before(ir, call, block, trigger_idx, doms)
            }
        }
        PolicyRequirement::RequireCall { any_of } => {
            if scope == PolicyScope::Module {
                let wanted: Vec<&str> = any_of
                    .iter()
                    .map(|c| crate::checks::last_segment(c))
                    .collect();
                return module_segs.iter().any(|s| wanted.contains(&s.as_str()));
            }
            any_of.iter().any(|c| {
                is_entry_guarded(ir, crate::checks::last_segment(c))
                    || guard_executes_before(ir, c, block, trigger_idx, doms)
            })
        }
        PolicyRequirement::NotCall { call } => {
            let seg = crate::checks::last_segment(call);
            !scope_segs(scope, fn_segs, module_segs)
                .iter()
                .any(|s| s == seg)
        }
        PolicyRequirement::RangeCheck { ops } => args.iter().any(|a| match a {
            Operand::Var(v) => is_range_guarded(ir, *v, ops, block, val_info),
            _ => false,
        }),
        PolicyRequirement::BannedArgLiteral { slot, values } => {
            if let Some(arg) = args.get(*slot)
                && let Some(s) = extract_literal_string(arg, ir, val_info)
            {
                let s_lower = s.to_ascii_lowercase();
                return !values.iter().any(|v| v.to_ascii_lowercase() == s_lower);
            }
            true
        }
        PolicyRequirement::RequiredArgLiteral { slot, values } => {
            if let Some(arg) = args.get(*slot)
                && let Some(s) = extract_literal_string(arg, ir, val_info)
            {
                let s_lower = s.to_ascii_lowercase();
                return values.iter().any(|v| v.to_ascii_lowercase() == s_lower);
            }
            false
        }
        PolicyRequirement::RequireArgKey { slot, keys } => {
            if *slot == usize::MAX {
                args.iter().any(|a| match a {
                    Operand::Var(v) => arg_has_key(ir, *v, keys),
                    _ => false,
                })
            } else {
                args.get(*slot).is_some_and(|arg| match arg {
                    Operand::Var(v) => arg_has_key(ir, *v, keys),
                    _ => false,
                })
            }
        }
        PolicyRequirement::RequireNamedArgLiteral { name, values } => {
            match named_arg_literal(name, args, arg_names, ir, val_info) {
                // The caller never set the flag: the violation the policy
                // exists to catch.
                None => false,
                // Unresolvable value: literal-only proof, so not a
                // violation. This is the conservative direction - it can
                // miss `secure=flag`, never invent it.
                Some(None) => true,
                // A provable literal must be one of the required values.
                Some(Some(s)) => values.iter().any(|v| v.eq_ignore_ascii_case(&s)),
            }
        }
        PolicyRequirement::BannedNamedArgLiteral { name, values } => {
            match named_arg_literal(name, args, arg_names, ir, val_info) {
                // The caller never set the flag: absent is NOT a violation.
                // An unresolvable value is not proof of one either.
                None | Some(None) => true,
                // A provable literal must NOT match any of the banned values.
                Some(Some(s)) => !values.iter().any(|v| v.eq_ignore_ascii_case(&s)),
            }
        }
    }
}

/// Push the evidence for one unmet requirement as structured parameters.
///
/// The engine records *what* failed - a requirement kind, the argument, the
/// offending literal, the values the policy expects - and
/// `frensense_lang::severity::policy_violation_detail` renders the sentence.
/// A policy finding used to carry only `finding_kind=policy`, so a report
/// said a rule fired without saying which call or argument it reacted to
/// (#243); composing that prose here would put wording back in the engine,
/// which is exactly the debt `purity-ratchet.py` exists to stop.
///
/// One record per unmet requirement: `policy_unmet` opens it, and
/// `policy_arg` / `policy_value` / `policy_expected` belong to the record
/// that precedes them, so the consumer groups them in order. The requirements
/// were already evaluated by [`requirement_holds`]; one that holds never
/// reaches here.
pub(super) fn requirement_evidence(
    req: &PolicyRequirement,
    ir: &FunctionIR,
    args: &[Operand],
    arg_names: &[String],
    val_info: &crate::analysis::value::ValueInfo,
    out: &mut Vec<(&'static str, String)>,
) {
    match req {
        PolicyRequirement::RequireNamedArgLiteral { name, values } => {
            let expected = values.join(",");
            match named_arg_literal(name, args, arg_names, ir, val_info) {
                Some(Some(v)) => evidence(out, "named_arg_value", name.clone(), Some(v), expected),
                Some(None) => evidence(out, "named_arg_unprovable", name.clone(), None, expected),
                None => evidence(out, "named_arg_missing", name.clone(), None, expected),
            }
        }
        PolicyRequirement::BannedNamedArgLiteral { name, values } => {
            let found = match named_arg_literal(name, args, arg_names, ir, val_info) {
                Some(Some(v)) => Some(v),
                _ => None,
            };
            evidence(
                out,
                "banned_arg_value",
                name.clone(),
                found,
                values.join(","),
            );
        }
        PolicyRequirement::GuardCall { call } => {
            evidence(out, "guard_call", call.clone(), None, String::new());
        }
        PolicyRequirement::RequireCall { any_of } => {
            evidence(out, "require_call", any_of.join(","), None, String::new());
        }
        PolicyRequirement::NotCall { call } => {
            evidence(out, "not_call", call.clone(), None, String::new());
        }
        PolicyRequirement::RangeCheck { ops } => {
            evidence(out, "range_check", ops.join(" "), None, String::new());
        }
        PolicyRequirement::BannedArgLiteral { slot, values } => evidence(
            out,
            "banned_arg_literal",
            (slot + 1).to_string(),
            None,
            values.join(","),
        ),
        PolicyRequirement::RequiredArgLiteral { slot, values } => evidence(
            out,
            "required_arg_literal",
            (slot + 1).to_string(),
            None,
            values.join(","),
        ),
        PolicyRequirement::RequireArgKey { keys, .. } => {
            evidence(out, "arg_key", String::new(), None, keys.join(","));
        }
    }
}

/// Append one evidence record to `out`.
fn evidence(
    out: &mut Vec<(&'static str, String)>,
    kind: &'static str,
    arg: String,
    value: Option<String>,
    expected: String,
) {
    out.push(("policy_unmet", kind.to_string()));
    out.push(("policy_arg", arg));
    if let Some(value) = value {
        out.push(("policy_value", value));
    }
    if !expected.is_empty() {
        out.push(("policy_expected", expected));
    }
}

/// The literal value of the keyword argument `name`.
///
/// Outer `None` = the caller never sets the argument; `Some(None)` = present
/// with a value the engine cannot resolve to a literal. Both
/// [`requirement_holds`] and [`requirement_evidence`] read the argument
/// through here so the verdict and the evidence can never disagree about
/// whether the flag was set.
fn named_arg_literal(
    name: &str,
    args: &[Operand],
    arg_names: &[String],
    ir: &FunctionIR,
    val_info: &crate::analysis::value::ValueInfo,
) -> Option<Option<String>> {
    let idx = arg_names
        .iter()
        .position(|n| n.eq_ignore_ascii_case(name))?;
    Some(
        args.get(idx)
            .and_then(|a| extract_literal_string(a, ir, val_info)),
    )
}

/// True when the function's own definition carries a decorator/attribute
/// whose call name is `seg` (`@guard`, `#[guard]`). A decorator executes
/// before ANY statement of the body, so it dominates every trigger in the
/// function by construction - the caller-side enforcement shape.
pub(super) fn is_entry_guarded(ir: &FunctionIR, seg: &str) -> bool {
    ir.entry_guards
        .iter()
        .any(|g| crate::checks::last_segment(g) == seg)
}

/// The bundler's fact extractor consults the SAME guard model the scanner
/// uses, so a corpus twin can teach a check whose negative suppresses the
/// trigger dominantly (a bare `guard(x);` statement before the trigger,
/// same block earlier or in a dominating block) even when no dataflow
/// connects the guard's value to the trigger's arguments. Argument-nested
/// calls (`new Date()` inside a `where: { lt: ... }` literal) are excluded,
/// as their span lies inside the trigger's argument span. Mechanism only;
/// conclusions stay bundle data.
pub fn guard_dominates_trigger_call(ir: &FunctionIR, guard_seg: &str, trigger_seg: &str) -> bool {
    let doms = control::dominators(ir);
    let call_span = |bid: BlockId, idx: usize| -> Option<(usize, usize)> {
        ir.blocks
            .get(&bid)
            .and_then(|b| b.instructions.get(idx))
            .and_then(|instr| match instr {
                Instruction::CallStatic { dest, .. }
                | Instruction::CallVirtual { dest, .. }
                | Instruction::CallPointer { dest, .. } => *dest,
                _ => None,
            })
            .and_then(|d| ir.var_metadata.get(&d).and_then(|m| m.byte_range))
    };
    for (&tb, block) in &ir.blocks {
        for (tidx, instr) in block.instructions.iter().enumerate() {
            let name = match instr {
                Instruction::CallStatic { func, .. } => func,
                Instruction::CallVirtual { method, .. } => method,
                _ => continue,
            };
            if crate::checks::last_segment(name) != trigger_seg {
                continue;
            }
            // Guard sites that execute before this trigger, with the
            // argument-nested coincidence excluded by span containment.
            for (&gb, gblock) in &ir.blocks {
                for (gi, ginstr) in gblock.instructions.iter().enumerate() {
                    let gname = match ginstr {
                        Instruction::CallStatic { func, .. } => func,
                        Instruction::CallVirtual { method, .. } => method,
                        _ => continue,
                    };
                    if crate::checks::last_segment(gname) != guard_seg {
                        continue;
                    }
                    let prev = if gb == tb {
                        gi < tidx
                    } else {
                        doms.get(&tb).is_some_and(|d| d.contains(&gb))
                    };
                    if !prev {
                        continue;
                    }
                    // Exclude guards nested inside the trigger's own
                    // argument lowering.
                    if let (Some(gs), Some(ts)) = (call_span(gb, gi), call_span(tb, tidx))
                        && gs.0 >= ts.0
                        && gs.1 <= ts.1
                    {
                        continue;
                    }
                    return true;
                }
            }
        }
    }
    false
}

/// Does `start` trace to an object construction carrying any of `keys`?
/// Fully-keyed object literals lower to `Allocate(kind: Object)` plus one
/// `StoreField { base, field }` per key, and the lowering records the pair
/// keys on the composite var's metadata (shorthand/mixed composites carry
/// the metadata without stores). Both paths are checked; plain `Assign`
/// hops are followed like the shape classifier in `forward/predicates.rs`
/// (`arg_is_idor_shape`), depth-bounded.
pub(super) fn arg_has_key(ir: &FunctionIR, start: VarId, keys: &[String]) -> bool {
    let mut frontier = vec![start];
    let mut seen: rustc_hash::FxHashSet<VarId> = rustc_hash::FxHashSet::default();
    seen.insert(start);
    for _ in 0..8 {
        let mut next = Vec::new();
        for v in frontier.drain(..) {
            // (1) Metadata path: the composite var remembers its pair keys.
            if ir
                .var_metadata
                .get(&v)
                .is_some_and(|m| m.object_keys.iter().any(|k| keys.contains(k)))
            {
                return true;
            }
            for b in ir.blocks.values() {
                for instr in &b.instructions {
                    match instr {
                        // (2) Store path: the literal's own per-key store
                        // (`where: ...`), checked by field name.
                        Instruction::StoreField {
                            base, field, src, ..
                        } if *base == v => {
                            if keys.iter().any(|k| k == field) {
                                return true;
                            }
                            // (3) Recurse into stored member objects:
                            // a nested `{ lt: ... }` is a fresh Allocate
                            // reached through the outer object's store.
                            if let Operand::Var(s) = src
                                && seen.insert(*s)
                            {
                                next.push(*s);
                            }
                        }
                        // (4) Plain assign hop keeps the shape identity.
                        Instruction::Assign {
                            dest,
                            src: Operand::Var(s),
                        } if *dest == v && seen.insert(*s) => {
                            next.push(*s);
                        }
                        _ => {}
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    false
}

/// Extract constant literal string/bool/int representation from an operand.
pub(super) fn extract_literal_string(
    op: &Operand,
    ir: &FunctionIR,
    val_info: &crate::analysis::value::ValueInfo,
) -> Option<String> {
    match op {
        Operand::StringLiteral(s) => Some(strip_quotes(s).to_string()),
        Operand::IntLiteral(i) => Some(i.to_string()),
        Operand::BoolLiteral(b) => Some(b.to_string()),
        Operand::Var(v) => {
            if let Some(s) = val_info.const_str(*v) {
                return Some(strip_quotes(s).to_string());
            }
            if let Some(c) = val_info.const_int(*v) {
                return Some(c.to_string());
            }
            if let Some(b) = val_info.const_bool(*v) {
                return Some(b.to_string());
            }
            for block in ir.blocks.values() {
                for instr in &block.instructions {
                    match instr {
                        Instruction::Assign { dest, src } if dest == v => {
                            return extract_literal_string(src, ir, val_info);
                        }
                        Instruction::Cast { dest, src, .. } if dest == v => {
                            return extract_literal_string(src, ir, val_info);
                        }
                        _ => {}
                    }
                }
            }
            None
        }
        _ => None,
    }
}
