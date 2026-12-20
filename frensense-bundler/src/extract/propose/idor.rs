// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Propose object-level authorization (IDOR) finder facts.
//!
//! IDOR is an *absence* rule: the positive calls a record finder keyed by a
//! request-supplied identity with no ownership proof, and the negative calls
//! the same finder with a binding to the authenticated principal. Neither
//! twin flows tainted data into a sink, so the taint delta pipeline sees
//! nothing to teach. The proposal reads the positive twin - the side that
//! still carries the bare request-derived identity payload - and records the
//! keys that payload uses as the finder's identity vocabulary. A negative
//! that binds every key to the principal still has to call the same finder,
//! which is what confirms the twin pair is teaching a finder fact.

use std::collections::BTreeSet;

use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::ir::function::{FunctionIR, Instruction, Operand, VarId};
use rustc_hash::{FxHashMap, FxHashSet};

use super::helpers::call_and_dest;
use crate::extract::candidate::Candidate;
use crate::extract::family::Family;

/// Only IDOR-class families propose an IDOR fact; other classes call database
/// helpers for ordinary data flow and must keep teaching sinks/sanitizers.
fn is_idor_class(family: &Family) -> bool {
    family.metadata.class.as_deref().is_some_and(|class| {
        let lower = class.to_ascii_lowercase();
        lower == "idor" || lower.contains("idor") || lower.starts_with("authz.")
    })
}

fn last_segment(call: &str) -> &str {
    call.rsplit('.').next().unwrap_or(call)
}

/// Per-function definition and dotted-path index, mirroring the authz
/// checker's view of which values derive from a parameter or name a principal.
struct IdorIndex {
    defs: FxHashMap<VarId, Vec<Operand>>,
    dotted: FxHashMap<VarId, String>,
}

fn instr_dest(ins: &Instruction) -> Option<VarId> {
    match ins {
        Instruction::Assign { dest, .. }
        | Instruction::LoadField { dest, .. }
        | Instruction::LoadElement { dest, .. }
        | Instruction::LoadGlobal { dest, .. }
        | Instruction::AddressOf { dest, .. }
        | Instruction::Dereference { dest, .. }
        | Instruction::Cast { dest, .. }
        | Instruction::ExtractValue { dest, .. }
        | Instruction::BinaryOp { dest, .. }
        | Instruction::UnaryOp { dest, .. }
        | Instruction::Await { dest, .. }
        | Instruction::Allocate { dest, .. } => Some(*dest),
        Instruction::CallStatic { dest, .. }
        | Instruction::CallVirtual { dest, .. }
        | Instruction::CallPointer { dest, .. }
        | Instruction::Yield { dest, .. } => *dest,
        _ => None,
    }
}

impl IdorIndex {
    fn build(ir: &FunctionIR) -> Self {
        let mut defs: FxHashMap<VarId, Vec<Operand>> = FxHashMap::default();
        let mut dotted: FxHashMap<VarId, String> = FxHashMap::default();
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let Some(dest) = instr_dest(ins) else {
                    continue;
                };
                match ins {
                    Instruction::Assign { src, .. }
                    | Instruction::Cast { src, .. }
                    | Instruction::UnaryOp { src, .. } => {
                        defs.insert(dest, vec![src.clone()]);
                    }
                    Instruction::AddressOf { src, .. } => {
                        defs.insert(dest, vec![Operand::Var(*src)]);
                    }
                    Instruction::Dereference { ptr, .. } => {
                        defs.insert(dest, vec![ptr.clone()]);
                    }
                    Instruction::Await { promise, .. } => {
                        defs.insert(dest, vec![promise.clone()]);
                    }
                    Instruction::BinaryOp { lhs, rhs, .. } => {
                        defs.insert(dest, vec![lhs.clone(), rhs.clone()]);
                    }
                    Instruction::LoadField { base, field, .. } => {
                        defs.insert(dest, vec![Operand::Var(*base)]);
                        let root = dotted
                            .get(base)
                            .cloned()
                            .or_else(|| Self::bare_name(ir, *base))
                            .unwrap_or_default();
                        dotted.insert(dest, format!("{root}.{field}"));
                    }
                    Instruction::LoadElement { base, index, .. } => {
                        defs.insert(dest, vec![Operand::Var(*base), index.clone()]);
                        let root = dotted
                            .get(base)
                            .cloned()
                            .or_else(|| Self::bare_name(ir, *base))
                            .unwrap_or_default();
                        dotted.insert(dest, format!("{root}[]"));
                    }
                    Instruction::CallStatic { args, .. } => {
                        defs.insert(dest, args.clone());
                    }
                    Instruction::CallVirtual {
                        method,
                        receiver,
                        args,
                        ..
                    } => {
                        let mut ops = vec![receiver.clone()];
                        ops.extend(args.iter().cloned());
                        defs.insert(dest, ops);
                        let root = match receiver {
                            Operand::Var(v) => dotted
                                .get(v)
                                .cloned()
                                .or_else(|| Self::bare_name(ir, *v))
                                .unwrap_or_default(),
                            _ => String::new(),
                        };
                        dotted.insert(dest, format!("{root}.{method}()"));
                    }
                    Instruction::CallPointer { args, .. } => {
                        defs.insert(dest, args.clone());
                    }
                    Instruction::ExtractValue { tuple, .. } => {
                        defs.insert(dest, vec![tuple.clone()]);
                    }
                    _ => {}
                }
            }
        }
        Self { defs, dotted }
    }

    fn bare_name(ir: &FunctionIR, var: VarId) -> Option<String> {
        ir.var_metadata
            .get(&var)
            .and_then(|m| m.source_name.clone())
    }

    fn param_derived(&self, ir: &FunctionIR, var: VarId) -> bool {
        let mut derived: FxHashSet<VarId> = ir.parameters.iter().copied().collect();
        loop {
            let mut changed = false;
            for (dest, ops) in &self.defs {
                if derived.contains(dest) {
                    continue;
                }
                let from_param = ops.iter().any(|op| match op {
                    Operand::Var(v) => derived.contains(v),
                    _ => false,
                });
                if from_param && derived.insert(*dest) {
                    changed = true;
                }
            }
            if !changed {
                return derived.contains(&var);
            }
        }
    }

    fn is_principal(&self, var: VarId, builtin: &FactTable) -> bool {
        let Some(path) = self.dotted.get(&var) else {
            return false;
        };
        let path = path.to_ascii_lowercase();
        builtin
            .auth_guard_hints
            .iter()
            .any(|hint| !hint.is_empty() && path.contains(hint.as_str()))
    }
}

/// The identity keys of one finder call: keyword argument names and object
/// literal fields whose value derives from a request parameter and is not the
/// authenticated principal. A principal-valued field is the *guard* the
/// negative adds, not part of the finder's identity vocabulary.
fn identity_keys(
    ir: &FunctionIR,
    builtin: &FactTable,
    index: &IdorIndex,
    args: &[Operand],
    arg_names: &[String],
) -> Vec<String> {
    let mut keys = BTreeSet::new();
    for (i, arg) in args.iter().enumerate() {
        let Operand::Var(var) = arg else { continue };
        if let Some(name) = arg_names.get(i) {
            if !name.is_empty()
                && index.param_derived(ir, *var)
                && !index.is_principal(*var, builtin)
            {
                keys.insert(name.clone());
            }
        }
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let Instruction::StoreField {
                    base, field, src, ..
                } = ins
                else {
                    continue;
                };
                if base != var {
                    continue;
                }
                let Operand::Var(src_var) = src else {
                    continue;
                };
                if index.param_derived(ir, *src_var) && !index.is_principal(*src_var, builtin) {
                    keys.insert(field.clone());
                }
            }
        }
    }
    keys.into_iter().collect()
}

/// Calls present in one side of the family, keyed by their last segment.
fn call_segments(irs: &[FunctionIR]) -> BTreeSet<String> {
    let mut calls = BTreeSet::new();
    for ir in irs {
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                if let Some((call, _)) = call_and_dest(ir, ins) {
                    calls.insert(last_segment(&call).to_string());
                }
            }
        }
    }
    calls
}

pub(super) fn propose(
    family: &Family,
    builtin: &FactTable,
    pos_irs: &[FunctionIR],
    neg_irs: &[FunctionIR],
) -> (Vec<Candidate>, Vec<String>) {
    let mut candidates = Vec::new();
    let mut notes = Vec::new();
    if !is_idor_class(family) {
        return (candidates, notes);
    }
    // The positive carries the bare identity payload; the negative adds the
    // ownership guard. Read the keys off the positive so a negative that
    // binds the lookup to the principal (`{ account: req.user.account }`)
    // still names the identity key its twin is keyed by.
    let neg_calls = call_segments(neg_irs);
    let mut seen: BTreeSet<(String, Vec<String>)> = BTreeSet::new();
    for ir in pos_irs {
        let index = IdorIndex::build(ir);
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let Some((call, _)) = call_and_dest(ir, ins) else {
                    continue;
                };
                let last = last_segment(&call);
                if !neg_calls.contains(last) {
                    continue;
                }
                if builtin.is_idor_finder_sink(&call) {
                    notes.push(format!(
                        "IDOR finder `{call}` not proposed: already a built-in finder sink"
                    ));
                    continue;
                }
                let (args, arg_names) = match ins {
                    Instruction::CallStatic {
                        args, arg_names, ..
                    }
                    | Instruction::CallVirtual {
                        args, arg_names, ..
                    }
                    | Instruction::CallPointer {
                        args, arg_names, ..
                    } => (args, arg_names),
                    _ => continue,
                };
                let keys = identity_keys(ir, builtin, &index, args, arg_names);
                if keys.is_empty() {
                    continue;
                }
                if !seen.insert((last.to_string(), keys.clone())) {
                    continue;
                }
                notes.push(format!(
                    "IDOR finder candidate: `{call}` keyed by {}",
                    keys.join(",")
                ));
                candidates.push(Candidate::IdorFinderSink {
                    call: call.clone(),
                    keys,
                });
            }
        }
    }
    (candidates, notes)
}
