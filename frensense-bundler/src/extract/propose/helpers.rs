// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The per-candidate helpers the proposal passes call.

use std::collections::BTreeSet;

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::{FactTable, PolicyRequirement};
use frensense_engine::ir::function::{FunctionIR, Instruction, Operand, Terminator, VarId};

use crate::extract::candidate::Candidate;
use crate::extract::family::Family;
use crate::extract::gate::{alerts, scan_variant};

pub(super) fn lower_variant(
    files: &[(String, String, String)],
    builtin: &FactTable,
) -> Vec<FunctionIR> {
    let mut lowered = Vec::new();
    for (path, source, ext) in files {
        if let Ok(functions) =
            frensense_engine::harness::lower_source_with_facts(path, source, ext, Some(builtin))
        {
            let mut functions: Vec<_> = functions.into_iter().collect();
            functions.sort_by(|a, b| a.0.cmp(&b.0));
            lowered.extend(functions.into_iter().map(|(_, ir)| ir));
        }
    }
    lowered
}

/// Narrow a sink candidate to the slots the family's positive actually taints,
/// and decide whether the remaining slots are a safe binding channel.
///
/// A sink candidate starts as all-arguments, which is the recall-safe reading
/// but explains nothing about the API's shape. The corpus already shows it: the
/// positive taints one argument, and a negative that taints a different one
/// proves that argument is a bound-parameter channel rather than a second
/// injection point. Both facts are proved by replay against the family itself:
///
/// * a slot is dangerous when arming *only* that slot keeps the positive
///   alerting and leaves the negative quiet;
/// * `binding_args_safe` is set when the negative alerted under all-arguments
///   and goes quiet once only the dangerous slots count - its taint travelled
///   through a non-dangerous slot.
///
/// No slot separating on its own returns the all-arguments reading: an
/// unproven narrowing must never shrink what the sink matches.
pub(super) fn narrow_sink(
    family: &Family,
    config: &TaintConfig,
    builtin: &FactTable,
    base: &Candidate,
) -> (BTreeSet<usize>, bool) {
    let Candidate::Sink { call, .. } = base else {
        return (BTreeSet::new(), false);
    };
    let files: Vec<(String, String, String)> = family
        .positives
        .iter()
        .chain(family.negatives.iter())
        .cloned()
        .collect();
    let Some(arity) = crate::extract::call_analysis::max_call_arity(&files, call) else {
        return (BTreeSet::new(), false);
    };
    // The all-arguments reading is what the gate would have trialed, so the
    // binding question is measured under it, not under the bare tables.
    let mut all_args = builtin.clone();
    crate::extract::candidate::apply_candidate(&mut all_args, base);
    let neg_alerts_all = alerts(&scan_variant(&family.negatives, config, &all_args));

    let mut dangerous = BTreeSet::new();
    for slot in 0..arity {
        let cand = sink_with_slots(base, [slot].into_iter().collect(), false);
        let mut trial = builtin.clone();
        crate::extract::candidate::apply_candidate(&mut trial, &cand);
        let pos_alerts = alerts(&scan_variant(&family.positives, config, &trial));
        let neg_alerts = alerts(&scan_variant(&family.negatives, config, &trial));
        if pos_alerts && !neg_alerts {
            dangerous.insert(slot);
        }
    }
    if dangerous.is_empty() {
        return (BTreeSet::new(), false);
    }

    // Binding channel: the negative's taint had to go somewhere, and it is not
    // the dangerous slot, so name those slots safe instead of merely ignored.
    let mut binding_args_safe = false;
    if neg_alerts_all {
        let cand = sink_with_slots(base, dangerous.clone(), false);
        let mut trial = builtin.clone();
        crate::extract::candidate::apply_candidate(&mut trial, &cand);
        binding_args_safe = !alerts(&scan_variant(&family.negatives, config, &trial));
    }
    (dangerous, binding_args_safe)
}

/// The callee name a call instruction names, as a member path when the IR
/// still knows the receiver.
///
/// A learned source fact is matched against the call's full path
/// (`acme_web.query_param`), so inference has to name the call the same way the
/// engine does. When the receiver has no source name the bare callee is all the
/// IR carries.
pub(super) fn call_and_dest(
    ir: &FunctionIR,
    instr: &Instruction,
) -> Option<(String, Option<VarId>)> {
    match instr {
        Instruction::CallStatic { func, dest, .. } => Some((func.clone(), *dest)),
        Instruction::CallVirtual {
            method,
            receiver: Operand::Var(r),
            dest,
            ..
        } => {
            let full = var_root_name(ir, *r, 6)
                .map(|root| format!("{root}.{method}"))
                .unwrap_or_else(|| method.clone());
            Some((full, *dest))
        }
        Instruction::CallVirtual { method, dest, .. } => Some((method.clone(), *dest)),
        _ => None,
    }
}

/// The source-level name a variable is written as, following the definitions
/// the IR keeps: its own recorded name, an alias, a global/module load, or a
/// member path. Bounded, because this names a candidate fact and is not an
/// analysis pass.
pub(super) fn var_root_name(ir: &FunctionIR, var: VarId, depth: u8) -> Option<String> {
    if let Some(name) = ir
        .var_metadata
        .get(&var)
        .and_then(|m| m.source_name.clone())
    {
        return Some(name);
    }
    if depth == 0 {
        return None;
    }
    for b in ir.blocks.values() {
        for instr in &b.instructions {
            match instr {
                Instruction::Assign {
                    dest,
                    src: Operand::Var(src),
                } if *dest == var => return var_root_name(ir, *src, depth - 1),
                Instruction::LoadGlobal { dest, name, .. } if *dest == var => {
                    return Some(name.clone());
                }
                Instruction::LoadField { dest, base, .. } if *dest == var => {
                    let base = var_root_name(ir, *base, depth - 1)?;
                    return Some(base);
                }
                Instruction::Cast {
                    dest,
                    src: Operand::Var(src),
                    ..
                } if *dest == var => return var_root_name(ir, *src, depth - 1),
                _ => {}
            }
        }
    }
    None
}

/// Destination variable of an instruction that merely carries a value on.
pub(super) fn value_dest(instr: &Instruction) -> Option<VarId> {
    match instr {
        Instruction::Assign { dest, .. }
        | Instruction::UnaryOp { dest, .. }
        | Instruction::BinaryOp { dest, .. }
        | Instruction::Cast { dest, .. }
        | Instruction::Await { dest, .. }
        | Instruction::ExtractValue { dest, .. } => Some(*dest),
        _ => None,
    }
}

/// Operand variables of a value-carrying instruction.
pub(super) fn operand_vars(instr: &Instruction) -> Vec<VarId> {
    let mut out = Vec::new();
    let mut push = |op: &Operand| {
        if let Operand::Var(v) = op {
            out.push(*v);
        }
    };
    match instr {
        Instruction::Assign { src, .. }
        | Instruction::UnaryOp { src, .. }
        | Instruction::Cast { src, .. } => push(src),
        Instruction::BinaryOp { lhs, rhs, .. } => {
            push(lhs);
            push(rhs);
        }
        Instruction::Await { promise, .. } => push(promise),
        Instruction::ExtractValue { tuple, .. } => push(tuple),
        _ => {}
    }
    out
}

/// Clone a sink candidate with a different slot set and binding flag.
pub(super) fn sink_with_slots(
    base: &Candidate,
    dangerous: BTreeSet<usize>,
    binding_args_safe: bool,
) -> Candidate {
    match base {
        Candidate::Sink {
            call,
            package,
            role,
            label,
            ..
        } => Candidate::Sink {
            call: call.clone(),
            package: package.clone(),
            dangerous,
            role: role.clone(),
            label: label.clone(),
            binding_args_safe,
        },
        other => other.clone(),
    }
}

/// The `(trigger, guard)` pair a policy/check candidate suppresses by, if any.
pub(super) fn candidate_guard(c: &Candidate) -> Option<(String, String)> {
    match c {
        Candidate::Policy { call, require, .. } => {
            for r in require {
                if let PolicyRequirement::GuardCall { call: guard } = r {
                    return Some((call.clone(), guard.clone()));
                }
            }
            None
        }
        Candidate::Check {
            call, unless_guard, ..
        } => unless_guard.as_ref().map(|g| (call.clone(), g.clone())),
        _ => None,
    }
}

/// Grounding test: does the guard call produce a value that reaches the
/// trigger call's argument vars in at least one of `irs`? Forward def-use
/// BFS from the guard's produced values over
/// `Assign`/`BinaryOp`/`UnaryOp`/`Cast`/`Await`/call-arg passes and
/// `StoreField{src}` (a stored value reaches its base object, which is how
/// `where: { lt: new Date() }` connects the `Date` result to the config
/// argument). Bounded (visited set + hop cap) - a proposal filter, not an
/// analysis pass.
pub(super) fn guard_feeds_trigger_args(
    irs: &[FunctionIR],
    guard_seg: &str,
    trigger_seg: &str,
) -> bool {
    for ir in irs {
        let mut guard_values: Vec<VarId> = Vec::new();
        let mut trigger_arg_vars: rustc_hash::FxHashSet<VarId> = Default::default();

        for b in ir.blocks.values() {
            for instr in &b.instructions {
                let (callee, dest, args) = match instr {
                    Instruction::CallStatic {
                        func, dest, args, ..
                    } => (func.rsplit('.').next().unwrap_or(func), dest.as_ref(), args),
                    Instruction::CallVirtual {
                        method, dest, args, ..
                    } => (
                        method.rsplit('.').next().unwrap_or(method),
                        dest.as_ref(),
                        args,
                    ),
                    _ => continue,
                };
                if callee == trigger_seg {
                    push_all_arg_vars(&mut trigger_arg_vars, args);
                }
                if callee == guard_seg {
                    guard_values.extend(dest.iter().map(|d| *d));
                }
            }
        }
        if guard_values.is_empty() || trigger_arg_vars.is_empty() {
            continue;
        }

        let mut seen: rustc_hash::FxHashSet<VarId> = Default::default();
        let mut frontier = guard_values;
        for _ in 0..64 {
            let mut next = Vec::new();
            for v in frontier.drain(..) {
                if trigger_arg_vars.contains(&v) {
                    return true;
                }
                // Control-flow guard: the guard's value gates whether the
                // trigger executes (feeds a branch/switch condition) even
                // though it never reaches the trigger's argument list
                // (`if (!verify_admin_permission(...)) return;`). This is a
                // legitimate discriminator, not a coincidental guard.
                for b in ir.blocks.values() {
                    let cond_is_v = match &b.terminator {
                        Terminator::Branch { cond, .. } => {
                            matches!(cond, Operand::Var(x) if *x == v)
                        }
                        Terminator::Switch { cond, .. } => {
                            matches!(cond, Operand::Var(x) if *x == v)
                        }
                        _ => false,
                    };
                    if cond_is_v {
                        return true;
                    }
                }
                for b in ir.blocks.values() {
                    for instr in &b.instructions {
                        if !operand_in_instr(instr, v) {
                            continue;
                        }
                        match instr {
                            Instruction::Assign { dest, .. }
                            | Instruction::BinaryOp { dest, .. }
                            | Instruction::UnaryOp { dest, .. }
                            | Instruction::Cast { dest, .. }
                            | Instruction::Await { dest, .. }
                            | Instruction::ExtractValue { dest, .. } => {
                                if seen.insert(*dest) {
                                    next.push(*dest);
                                }
                            }
                            Instruction::CallStatic { dest, .. }
                            | Instruction::CallVirtual { dest, .. }
                            | Instruction::CallPointer { dest, .. } => {
                                if let Some(d) = dest {
                                    if seen.insert(*d) {
                                        next.push(*d);
                                    }
                                }
                            }
                            // value reaches the object it is stored into
                            Instruction::StoreField { base, .. }
                            | Instruction::StoreElement { base, .. } => {
                                if seen.insert(*base) {
                                    next.push(*base);
                                }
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
    }
    false
}

/// True when `v` appears in any operand position of `instr`.
pub(super) mod ir_uses;

use ir_uses::*;

pub(super) fn candidate_keys(candidates: &[Candidate]) -> String {
    if candidates.is_empty() {
        return "(none)".to_string();
    }
    candidates
        .iter()
        .map(|c| match c {
            Candidate::Sink { call, package, .. } => match package {
                Some(p) => format!("sink:{p}:{call}"),
                None => format!("sink:{call}"),
            },
            Candidate::Sanitizer {
                call,
                package,
                guard,
                ..
            } => {
                let g = if *guard { "guard" } else { "fn" };
                match package {
                    Some(p) => format!("san:{p}:{call}:{g}"),
                    None => format!("san:{call}:{g}"),
                }
            }
            Candidate::Check { rule, call, .. } => format!("check:{rule}:{call}"),
            Candidate::Policy { rule, call, .. } => format!("policy:{rule}:{call}"),
            Candidate::MemoryContract { name, .. } => format!("mem:{name}"),
            Candidate::IntegerOverflowRule { rule, .. } => format!("io_rule:{rule}"),
            _ => "candidate".to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Mirrors the engine's import normalization (`graph/module.rs`): a
/// `node:` builtin keeps only its bare name, so a check/sink policy scoped
/// to `node:crypto` can match the engine's stored import token.
pub(crate) fn normalize_pkg(pkg: &str) -> &str {
    pkg.strip_prefix("node:").unwrap_or(pkg)
}

pub(super) fn package_for_call(family: &Family, call: &str, is_negative: bool) -> Option<String> {
    // The order mirrors the engine's token model: collect the import
    // tokens the family's files actually ship, then resolve the call's
    // package to one of them. The engine's package filter compares the
    // fact's token to its import map exactly, so a published fact must
    // carry a token that appears verbatim in the scanned files (declared
    // aliases like `package: prisma` for `@prisma/client` otherwise drop
    // their whole fact at the replay gate as "positive never alerts").
    let mut import_pkgs: Vec<String> = Vec::new();
    for files in [
        if is_negative {
            family.negatives.iter()
        } else {
            family.positives.iter()
        },
        family.positives.iter(),
    ] {
        for (_path, source, ext) in files {
            if let Some(spec) = frensense_lang::spec_for_ext(ext) {
                let mut parser = tree_sitter::Parser::new();
                if parser.set_language(&spec.tree_sitter_language()).is_ok() {
                    if let Some(tree) = parser.parse(source, None) {
                        for imp in spec.extract_imports(tree.root_node(), source) {
                            let norm = normalize_pkg(&imp.package).to_string();
                            if !import_pkgs.contains(&norm) {
                                import_pkgs.push(norm);
                            }
                        }
                    }
                }
            }
        }
    }
    // A family-declared package wins — but resolve the alias to the real
    // import token when the declared name is not a verbatim import:
    // `prisma` matches the npm scope of `@prisma/client`; `crypto` matches
    // the builtin `node:crypto`.
    if let Some(pkg) = &family.metadata.package {
        if import_pkgs.iter().any(|t| t == pkg) {
            return Some(pkg.clone());
        }
        if let Some(tok) = import_pkgs.iter().find(|t| {
            t.strip_prefix("node:") == Some(pkg.as_str())
                || t.strip_prefix('@')
                    .and_then(|s| s.split_once('/'))
                    .map(|(scope, _rest)| scope == pkg)
                    .unwrap_or(false)
        }) {
            return Some(tok.clone());
        }
        return Some(pkg.clone());
    }
    // A declared origin covers the receiver the import table cannot name: a
    // helper that returns a client built elsewhere (`get_conn()`). Without it
    // the fact would ship unscoped, arming the call on any receiver that
    // happens to share the name.
    if let Some(origin) = &family.metadata.origin {
        return Some(origin.clone());
    }
    let receiver = call.split('.').next().unwrap_or(call);
    for files in [
        if is_negative {
            family.negatives.iter()
        } else {
            family.positives.iter()
        },
        family.positives.iter(),
    ] {
        for (_path, source, ext) in files {
            if let Some(spec) = frensense_lang::spec_for_ext(ext) {
                let mut parser = tree_sitter::Parser::new();
                if parser.set_language(&spec.tree_sitter_language()).is_ok() {
                    if let Some(tree) = parser.parse(source, None) {
                        let imports = spec.extract_imports(tree.root_node(), source);
                        if let Some(imp) = imports.iter().find(|i| {
                            i.local_name == call
                                || i.local_name == receiver
                                || i.symbol.as_deref() == Some(call)
                        }) {
                            return Some(normalize_pkg(&imp.package).to_string());
                        }
                    }
                }
            }
        }
    }
    None
}
