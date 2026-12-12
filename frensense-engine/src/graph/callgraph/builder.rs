// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub. All rights reserved.
// Commercial use requires a separate license: https://friehub.com/licensing

use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeSet;

use crate::ir::function::*;

use super::element_calls::is_constructor_name;
use super::{CallGraph, CallTarget, facts, facts::FnFacts, method_key, namespace, receiver};
use crate::graph::module::{FileAliases, NamespaceBindings};

/// Input: every function's IR, keyed by program-level name (the same map the
/// `ProgramSvfg` builder consumes).
#[derive(Debug)]
pub(crate) struct CallGraphBuilder<'a> {
    pub(super) irs: &'a FxHashMap<String, &'a FunctionIR>,
    aliases: Option<&'a FileAliases>,
    pub(super) fn_file: Option<&'a FxHashMap<String, String>>,
    pub(super) namespaces: Option<&'a NamespaceBindings>,
}

impl<'a> CallGraphBuilder<'a> {
    /// Creates a builder over `irs`, keyed by program-level function name, with no import aliases.
    pub(crate) fn new(irs: &'a FxHashMap<String, &'a FunctionIR>) -> Self {
        Self {
            irs,
            aliases: None,
            fn_file: None,
            namespaces: None,
        }
    }

    /// Supplies per-file import aliases and the function-to-file map, so a call through an imported symbol resolves to the function it names.
    pub(crate) fn with_aliases(
        mut self,
        aliases: Option<&'a FileAliases>,
        fn_file: Option<&'a FxHashMap<String, String>>,
    ) -> Self {
        self.aliases = aliases;
        self.fn_file = fn_file;
        self
    }

    fn resolve_call_alias<'b>(&'b self, fname: &str, symbol: &'b str) -> &'b str {
        if let Some(fn_file) = self.fn_file
            && let Some(aliases) = self.aliases
            && let Some(file) = fn_file.get(fname)
            && let Some(file_map) = aliases.get(file)
            && let Some(target) = file_map.get(symbol)
        {
            return target.as_str();
        }
        symbol
    }

    /// Resolves every call site in every function and returns the call graph.
    pub(crate) fn build(&self) -> CallGraph {
        let mut functions: Vec<String> = self.irs.keys().cloned().collect();
        functions.sort();
        let fn_set: FxHashSet<String> = functions.iter().cloned().collect();
        let facts = facts::per_function_facts(self.irs, &fn_set);
        let called_params = facts::called_parameters(self.irs);

        let returns_receiver = super::receiver_chain::returns_receiver(self.irs, &facts);

        // ---- Pass 3: resolve every call site -------------------------------
        let mut graph = CallGraph {
            functions,
            ..CallGraph::default()
        };

        for (fname, ir) in self.irs {
            let f = &facts[fname.as_str()];
            // `dest -> class` for a call whose method returned its receiver.
            let mut kept_receiver: FxHashMap<VarId, String> = FxHashMap::default();
            // Classes read off a `new Kind(...)` spelling, not from an
            // allocation instruction. A guess must not pick a class-qualified
            // method: only the bare program name resolves through it.
            let mut guessed_classes: FxHashSet<String> = FxHashSet::default();

            for block in ir.blocks.values() {
                for (idx, instr) in block.instructions.iter().enumerate() {
                    let site_key = ((*fname).clone(), (block.id.0, idx));
                    let mut targets: Vec<CallTarget> = Vec::new();
                    let mut external_name: Option<String> = None;

                    match instr {
                        Instruction::CallStatic { func, .. } => {
                            // A call to one of this function's own parameters is
                            // a call through a function value, not a named
                            // external callee: the callback pass binds it to the
                            // function the caller passed.
                            if facts::param_slot_by_name(ir, func).is_some() {
                                continue;
                            }
                            let resolved_func = self.resolve_call_alias(fname, func);
                            if self.irs.contains_key(resolved_func) {
                                targets.push(CallTarget::Function(resolved_func.to_string()));
                            } else {
                                // `new Kind(...)` lowers to a static call named
                                // after the class, and the class has no program
                                // function here (its methods are lowered under
                                // their bare names). Remember the result's class
                                // so a method call on it resolves.
                                if is_constructor_name(resolved_func)
                                    && let Instruction::CallStatic {
                                        dest: Some(dest), ..
                                    } = instr
                                {
                                    kept_receiver.insert(*dest, resolved_func.to_string());
                                    guessed_classes.insert(resolved_func.to_string());
                                }
                                external_name = Some(resolved_func.to_string());
                            }
                        }

                        Instruction::CallVirtual {
                            method, receiver, ..
                        } => {
                            let resolved_method = self.resolve_call_alias(fname, method);
                            // `table[0](x)`: an element call whose slot holds a
                            // function name. The lowering spells the index as
                            // the method name, so resolve the store.
                            if resolved_method.chars().all(|c| c.is_ascii_digit())
                                && let Operand::Var(r) = receiver
                                && let Some(fun) = self.element_fn_ref(ir, f, *r, resolved_method)
                            {
                                targets.push(CallTarget::Function(fun));
                                targets.sort();
                                targets.dedup();
                                graph.sites.insert(site_key, targets);
                                continue;
                            }
                            // `fn.call(thisArg, ...)` / `fn.apply(thisArg, [..])`
                            // name no method: the receiver IS the function.
                            if matches!(resolved_method, "call" | "apply")
                                && let Operand::Var(r) = receiver
                                && let Some(fun) = self.follow_alias_to_fn(*r, f)
                            {
                                let fun = self.resolve_call_alias(fname, &fun).to_string();
                                targets.push(CallTarget::Function(fun));
                                targets.sort();
                                targets.dedup();
                                graph.sites.insert(site_key, targets);
                                continue;
                            }
                            if let Some(target) =
                                namespace::receiver_root(ir, receiver).and_then(|root| {
                                    self.resolve_namespace_member(fname, root, resolved_method)
                                })
                            {
                                targets.push(CallTarget::Function(target));
                                targets.sort();
                                targets.dedup();
                                graph.sites.insert(site_key, targets);
                                continue;
                            }
                            // Receiver → class:
                            let (class, guessed) = match receiver {
                                Operand::Var(r) => {
                                    if let Some(c) = f.classes.get(r) {
                                        (Some(c.clone()), false)
                                    } else if let Some(c) =
                                        // The lowering may copy the call result
                                        // first (`$t = qb.setCommand(x); $u = $t`),
                                        // so compare the copy chain's root.
                                        kept_receiver.get(&self.alias_root(f, *r))
                                    {
                                        let guessed = guessed_classes.contains(c);
                                        (Some(c.clone()), guessed)
                                    } else {
                                        // Follow alias chains to an allocation.
                                        (self.follow_alias_to_class(*r, f), false)
                                    }
                                }
                                _ => (None, false),
                            };
                            // `this` receiver: the enclosing function's own
                            // name may be a qualified `Class.method`.
                            let class = class.or_else(|| receiver::this_class_of(fname));

                            match class {
                                Some(c) => {
                                    let key = method_key(&c, resolved_method);
                                    // The class-qualified key wins; the lowering
                                    // also names a method by its bare name, and
                                    // a class whose methods are lowered that way
                                    // resolves through the fallback.
                                    let callee = if !guessed && self.irs.contains_key(&key) {
                                        Some(key)
                                    } else if self.irs.contains_key(resolved_method) {
                                        Some(resolved_method.to_string())
                                    } else {
                                        None
                                    };
                                    match callee {
                                        Some(callee) => {
                                            // A method that returns its receiver
                                            // keeps the object, so a chained
                                            // call on the result resolves too.
                                            if let Instruction::CallVirtual {
                                                dest: Some(dest),
                                                ..
                                            } = instr
                                                && returns_receiver.contains(&callee)
                                            {
                                                kept_receiver.insert(*dest, c.clone());
                                            }
                                            if callee == method_key(&c, resolved_method) {
                                                targets.push(CallTarget::Method {
                                                    class: c,
                                                    method: resolved_method.to_string(),
                                                });
                                            } else {
                                                // Unqualified registration
                                                // fallback. The push makes the
                                                // site internal, so no external
                                                // name can be observed here.
                                                targets.push(CallTarget::Function(callee));
                                            }
                                        }
                                        None => {
                                            external_name = Some(resolved_method.to_string());
                                        }
                                    }
                                }
                                None => {
                                    // Unknown receiver (library object or
                                    // unresolved import). Record the site as
                                    // external ONLY: binding it to a program
                                    // function that merely shares the bare
                                    // method name (`client.get` -> a local
                                    // `get` helper) fabricates interprocedural
                                    // edges, pulling unrelated same-named
                                    // functions into the taint walk. Bare-name
                                    // binding here was the dominant
                                    // false-positive source (tests/mre audit).
                                    external_name = Some(resolved_method.to_string());
                                }
                            }
                        }

                        Instruction::CallPointer { func_ptr, .. } => {
                            match func_ptr {
                                Operand::Var(v) => {
                                    match self.follow_alias_to_fn(*v, f) {
                                        Some(fun) => {
                                            let resolved_fun = self.resolve_call_alias(fname, &fun);
                                            targets.push(CallTarget::Function(
                                                resolved_fun.to_string(),
                                            ));
                                        }
                                        None => {
                                            // Formal parameter called as a
                                            // function pointer: resolved by
                                            // the callback pass (step 4) when
                                            // callers pass fn refs into this
                                            // slot. Nothing to record here.
                                            let is_called_param =
                                                ir.parameters.iter().enumerate().any(
                                                    |(slot, &pv)| {
                                                        pv == *v
                                                            && called_params
                                                                .contains(&((*fname).clone(), slot))
                                                    },
                                                );
                                            if !is_called_param {
                                                external_name = Some("<indirect>".to_string());
                                            }
                                        }
                                    }
                                }
                                Operand::StringLiteral(name) => {
                                    let resolved_name = self.resolve_call_alias(fname, name);
                                    if self.irs.contains_key(resolved_name) {
                                        targets
                                            .push(CallTarget::Function(resolved_name.to_string()));
                                    } else {
                                        external_name = Some(resolved_name.to_string());
                                    }
                                }
                                _ => {
                                    external_name = Some("<indirect>".to_string());
                                }
                            }
                        }

                        _ => continue,
                    }

                    // ---- Step 4 (callback edges): every call that passes a
                    // function reference into a CALLED parameter slot of an
                    // internal callee gains an edge to the referenced fn.
                    // Handled below in `install_callback_edges`.

                    targets.sort();
                    targets.dedup();

                    let has_internal = !targets.is_empty();
                    match (has_internal, external_name) {
                        (true, _) => {
                            graph.sites.insert(site_key, targets);
                        }
                        (false, Some(name)) => {
                            graph.unresolved.insert(site_key, name);
                        }
                        (false, None) => {
                            graph.sites.insert(site_key, targets);
                        }
                    }
                }
            }
        }

        // ---- Step 3b: event registration -> dispatch -----------------------
        // `bus.on("x", handler)` registers a handler and `bus.emit("x", v)`
        // calls it. The emitter is a library object, so no receiver class
        // resolves, and the handler used to be unreachable from the emit site.
        self.install_event_edges(&mut graph, &facts);

        // ---- Step 4: callback (higher-order) edges --------------------------
        self.install_callback_edges(&mut graph, &facts);

        // ---- Finalize edges --------------------------------------------------
        let mut edges: FxHashMap<String, BTreeSet<String>> = Default::default();
        let mut redges: FxHashMap<String, BTreeSet<String>> = Default::default();
        let fn_names: FxHashSet<&str> = graph.functions.iter().map(|s| s.as_str()).collect();
        for ((caller, _site), targets) in &graph.sites {
            for t in targets {
                if let Some(key) = t.internal_key()
                    && fn_names.contains(key.as_str())
                {
                    edges.entry(caller.clone()).or_default().insert(key.clone());
                    redges.entry(key).or_default().insert(caller.clone());
                }
            }
        }
        graph.edges = edges
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        graph.reverse_edges = redges
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        graph
    }

    /// Follow `v`'s alias chain to a function reference, if any.
    pub(super) fn follow_alias_to_fn(&self, v: VarId, f: &FnFacts) -> Option<String> {
        let mut cur = v;
        let mut hops = 0;
        loop {
            if let Some(fun) = f.fn_refs.get(&cur) {
                return Some(fun.clone());
            }
            let next = f.aliases.get(&cur)?;
            if *next == cur {
                return None; // cycle guard
            }
            if hops > 32 {
                crate::telemetry::Cap::CallgraphHops.record();
                return None;
            }
            cur = *next;
            hops += 1;
        }
    }
}
