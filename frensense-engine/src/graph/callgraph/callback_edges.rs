// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Callback (higher-order) edges: a call passing a function reference into a
//! called parameter slot of an internal callee gains an edge to the referenced
//! function, and a higher-order method (`map`, `then`, ...) gains an edge to
//! the function it is handed.
//!
//! Split out of `builder.rs` to keep that file under its size limit.

use rustc_hash::FxHashMap;

use super::facts::{self, FnFacts};
use super::{method_key, receiver, CallGraph, CallGraphBuilder, CallTarget};
use crate::ir::function::*;

impl<'a> CallGraphBuilder<'a> {
    /// For each internal call site passing a fn-ref Var at argument slot `s`,
    /// where slot `s` of the callee is a called parameter, add an edge to the
    /// referenced function, as an extra target on the site.
    pub(super) fn install_callback_edges(
        &self,
        graph: &mut CallGraph,
        facts: &FxHashMap<&str, FnFacts>,
    ) {
        let called_params = facts::called_parameters(self.irs);

        let mut extra_targets: FxHashMap<(String, (usize, usize)), Vec<CallTarget>> =
            FxHashMap::default();

        for (fname, ir) in self.irs {
            let Some(f) = facts.get(fname.as_str()) else {
                continue;
            };
            for block in ir.blocks.values() {
                for (idx, instr) in block.instructions.iter().enumerate() {
                    let args: &[Operand] = match instr {
                        Instruction::CallStatic { args, .. }
                        | Instruction::CallVirtual { args, .. }
                        | Instruction::CallPointer { args, .. } => args,
                        _ => continue,
                    };

                    // Argument slots: no receiver here (receiver occupies
                    // slot 0 in the interprocedural layer, but the callee's
                    // *formal* slots line up with the explicit args only for
                    // static calls; virtual calls shift by one, handled by
                    // using explicit-arg position + 1 for virtual).
                    let is_virtual = matches!(instr, Instruction::CallVirtual { .. });
                    let slot_offset = if is_virtual { 1 } else { 0 };

                    for (pos, a) in args.iter().enumerate() {
                        // Args carry fn refs either directly (a string literal
                        // naming a program function) or via a Var whose alias
                        // chain resolves to one. Both shapes occur in lowered
                        // code; treat them identically.
                        let target_fn: String = match a {
                            Operand::Var(av) => match self.follow_alias_to_fn(*av, f) {
                                Some(t) => t,
                                None => continue,
                            },
                            Operand::StringLiteral(name) => {
                                if !self.irs.contains_key(name) {
                                    continue;
                                }
                                name.clone()
                            }
                            _ => continue,
                        };
                        // Which internal function will receive it?
                        let callee_key: Option<String> = match instr {
                            Instruction::CallStatic { func, .. } => {
                                if self.irs.contains_key(func) {
                                    Some(func.clone())
                                } else {
                                    None
                                }
                            }
                            Instruction::CallVirtual {
                                method, receiver, ..
                            } => {
                                let class = match receiver {
                                    Operand::Var(r) => f.classes.get(r).cloned(),
                                    _ => None,
                                }
                                .or_else(|| receiver::this_class_of(fname));
                                match class {
                                    Some(c) => {
                                        let k = method_key(&c, method);
                                        if self.irs.contains_key(&k) {
                                            Some(k)
                                        } else if self.irs.contains_key(method) {
                                            Some(method.clone())
                                        } else {
                                            None
                                        }
                                    }
                                    None => {
                                        // Unknown receiver: never bind the
                                        // callee by bare method name (same FP
                                        // class as the pass-3 unknown-receiver
                                        // arm). The callback edge still lands
                                        // via the fn-ref argument when the
                                        // receiving slot is known.
                                        None
                                    }
                                }
                            }
                            _ => None, // CallPointer target resolution above
                        };
                        let is_higher_order_method = match instr {
                            Instruction::CallVirtual { method, .. } => {
                                matches!(
                                    method.as_str(),
                                    "map"
                                        | "and_then"
                                        | "then"
                                        | "flatMap"
                                        | "flat_map"
                                        | "forEach"
                                        | "for_each"
                                        | "filter"
                                )
                            }
                            _ => false,
                        };

                        if is_higher_order_method {
                            extra_targets
                                .entry(((*fname).clone(), (block.id.0, idx)))
                                .or_default()
                                .push(CallTarget::Function(target_fn.clone()));
                        } else if let Some(callee_key) = callee_key {
                            let formal_slot = pos + slot_offset;
                            if called_params.contains(&(callee_key, formal_slot)) {
                                extra_targets
                                    .entry(((*fname).clone(), (block.id.0, idx)))
                                    .or_default()
                                    .push(CallTarget::Function(target_fn));
                            }
                        }
                    }
                }
            }
        }

        for (site, mut tgts) in extra_targets {
            tgts.sort();
            tgts.dedup();
            graph.unresolved.remove(&site);
            let entry = graph.sites.entry(site).or_default();
            for t in tgts {
                if !entry.contains(&t) {
                    entry.push(t);
                }
            }
            entry.sort();
            entry.dedup();
        }
    }
}
