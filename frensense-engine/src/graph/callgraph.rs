// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Call-graph construction and dispatch resolution (§8.1)
//!
//! `ProgramSvfg::discover_bindings` resolves callees by
//! **exact string match** against a flat function-name index. That breaks on
//! the three constructs real code is made of:
//!
//! 1. **Aliased callees**, `const h = helper; h(x)`, re-exports. The call
//!    site says `h`, the function is named `helper`.
//! 2. **Method calls**, `db.query(...)` lowers to `CallVirtual { method:
//!    "query", receiver }`. The callee is `query` *on the receiver's class*,
//!    `query` alone matches every class in the program.
//! 3. **Higher-order calls**, `CallPointer { func_ptr: Var(v) }` where `v`
//!    holds a function reference or a callback parameter
//!    (`router.get(path, handler)` lowers the handler reference to a Var).
//!
//! This module resolves all three into `CallTarget`s per call site, using
//! only information in the lowered IRs:
//!
//! * **Alias chains**, SSA `Assign` chains over function-reference Vars.
//! * **Class method tables**, `Allocate { kind: ClassInstance(class) }` ties
//!   a receiver Var to its class; `this`-receivers resolve through the
//!   enclosing method's qualified name (`Class.method`).
//! * **Callback (higher-order) edges**, two-step Andersen-style treatment at
//!   function granularity: (a) find parameters that are *called* anywhere,
//!   (b) for each call site passing a function reference into such a
//!   parameter slot, add an edge caller → referenced function.
//!
//! Unresolved sites stay unresolved: the interprocedural layer keeps its
//! sound conservative pass-through edges for them. Resolution only ever adds
//! precision, it never removes the sound fallback.
//!
//! ## Determinism
//!
//! All iterations run over sorted keys; candidate lists are sorted+deduped.
//! The graph is byte-stable across runs (the corpus store hashes it).

use rustc_hash::{FxHashMap, FxHashSet};

use crate::graph::module::FileAliases;

mod facts;
mod namespace;
mod receiver;

use facts::FnFacts;
use std::collections::BTreeSet;

use crate::ir::function::*;

mod query;

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

/// A resolved callee. One call site may resolve to several targets (dynamic
/// dispatch, callbacks); the interprocedural layer installs cross edges for
/// every target, sound (any target may run) and precise enough for taint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum CallTarget {
    /// A function in the analysed program, by its program-level key.
    Function(String),
    /// `Class.method` dispatch on a receiver of known class.
    Method {
        /// Class of the receiver.
        class: String,
        /// Method name.
        method: String,
    },
}

impl CallTarget {
    /// The program-function key this target resolves to, if internal.
    /// Method targets resolve under the `Class.method` key convention (see
    /// [`method_key`]).
    pub(crate) fn internal_key(&self) -> Option<String> {
        match self {
            CallTarget::Function(n) => Some(n.clone()),
            CallTarget::Method { class, method } => Some(method_key(class, method)),
        }
    }
}

/// Program-index key for a method implementation. The project lowering
/// registers methods qualified as `Class.method`; bare-named duplicates are
/// matched by the caller (interprocedural layer) as a fallback.
pub(crate) fn method_key(class: &str, method: &str) -> String {
    format!("{class}.{method}")
}

// ---------------------------------------------------------------------------
// The graph
// ---------------------------------------------------------------------------

/// Resolved call graph: per-call-site targets plus program-level edges.
#[derive(Debug, Default)]
pub(crate) struct CallGraph {
    /// Program functions, sorted (the IR map's keys).
    pub functions: Vec<String>,
    /// `(caller_fn, (block, instr_idx)) → resolved targets` for every call
    /// instruction encountered. Sites whose *only* target is external are
    /// recorded in [`CallGraph::unresolved`] instead.
    pub sites: FxHashMap<(String, (usize, usize)), Vec<CallTarget>>,
    /// Internal edges: caller → sorted callee keys.
    pub edges: FxHashMap<String, Vec<String>>,
    /// Reverse internal edges: callee → sorted callers.
    pub reverse_edges: FxHashMap<String, Vec<String>>,
    /// Sites with no internal target, mapped to their best-known external
    /// name (for the fact layer and diagnostics).
    pub unresolved: FxHashMap<(String, (usize, usize)), String>,
}

// ---------------------------------------------------------------------------
// The builder
// ---------------------------------------------------------------------------

/// Input: every function's IR, keyed by program-level name (the same map the
/// `ProgramSvfg` builder consumes).
#[derive(Debug)]
pub(crate) struct CallGraphBuilder<'a> {
    irs: &'a FxHashMap<String, &'a FunctionIR>,
    aliases: Option<&'a FileAliases>,
    fn_file: Option<&'a FxHashMap<String, String>>,
    namespaces: Option<&'a FxHashMap<String, FxHashMap<String, String>>>,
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

        // Program-wide member index: `(owner, member) → defining keys`.
        // Lowering names a method by its bare member name, so this is the
        // only link between a call site's receiver and the body that serves
        // it (`dao.get(..)` → the `get` defined on `dao`).
        let members = member_index(self.irs);
        // What a function yields: a constructor/factory whose only returned
        // value is a call result names the owner of that result
        // (`def mk(): return Dao()` → `mk` yields `Dao`).
        let returns_owner = returns_owner_index(self.irs, &facts);
        // Module-scope bindings and the owner that produced them
        // (`const d = new Dao()` at file scope, used inside a handler).
        let scope_owners = scope_binding_owners(self.irs, &facts, &returns_owner);
        // A file-scope binding holding the function a factory returns
        // (`g = mk()` where `mk` returns a closure).
        let returns_fn = returns_fn_index(self.irs, &facts);
        let scope_fns = scope_binding_fns(self.irs, &facts, &returns_fn);
        // Function-pointer members assigned per scope: `d.run = dao_run`.
        let scope_fields = scope_field_stores(&facts);

        // ---- Pass 3: resolve every call site -------------------------------
        let mut graph = CallGraph {
            functions,
            ..CallGraph::default()
        };

        for (fname, ir) in self.irs {
            let f = &facts[fname.as_str()];

            for block in ir.blocks.values() {
                for (idx, instr) in block.instructions.iter().enumerate() {
                    let site_key = ((*fname).clone(), (block.id.0, idx));
                    let mut targets: Vec<CallTarget> = Vec::new();
                    let mut external_name: Option<String> = None;

                    match instr {
                        Instruction::CallStatic { func, .. } => {
                            let resolved_func = self.resolve_call_alias(fname, func);
                            if self.irs.contains_key(resolved_func) {
                                targets.push(CallTarget::Function(resolved_func.to_string()));
                            } else if let Some((owner, member)) = resolved_func.rsplit_once("::")
                                && !self
                                    .member_targets(fname, &members, owner, member)
                                    .is_empty()
                            {
                                // An associated call names its owner itself
                                // (`Dao::load`), which is how Rust and C++
                                // write a member that takes no receiver.
                                targets.extend(
                                    self.member_targets(fname, &members, owner, member)
                                        .into_iter()
                                        .map(CallTarget::Function),
                                );
                            } else if let Some(inner) =
                                self.scoped_fn(&scope_fns, fname, resolved_func)
                            {
                                // A file-scope binding holding the function a
                                // factory returns (`g = mk()`), called from a
                                // scope that does not shadow the name.
                                targets.push(CallTarget::Function(inner.clone()));
                            } else {
                                external_name = Some(resolved_func.to_string());
                            }
                        }

                        Instruction::CallVirtual {
                            method, receiver, ..
                        } => {
                            let resolved_method = self.resolve_call_alias(fname, method);
                            // A namespace binding carries the module it
                            // names, stronger evidence than anything derived
                            // from the receiver's class or the enclosing
                            // function's name, so it is consulted first.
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
                            // Method dispatch through a program-declared
                            // owner: the receiver's own root name
                            // (`dao.get`, `Dao.get`), or the class/factory
                            // that produced it (`const d = new Dao()`). A
                            // named lookup - the owner is a class or binding
                            // this program declares - never the bare method
                            // name the unknown-receiver arm refuses to bind.
                            let mut owner_hit = false;
                            for owner in
                                self.receiver_owners(fname, ir, f, &returns_owner, &scope_owners, receiver)
                            {
                                let keys =
                                    self.member_targets(fname, &members, &owner, resolved_method);
                                if keys.is_empty() {
                                    continue;
                                }
                                targets.extend(keys.into_iter().map(CallTarget::Function));
                                owner_hit = true;
                            }
                            if !owner_hit {
                                // A function-pointer member assigned in this
                                // scope or an enclosing one: in C (and in plain
                                // JS objects) the stored function is the body
                                // that serves the call.
                                for name in self.receiver_root_names(ir, f, receiver) {
                                    for target in self.field_targets(
                                        &scope_fields,
                                        fname,
                                        &name,
                                        resolved_method,
                                    ) {
                                        targets.push(CallTarget::Function(target));
                                        owner_hit = true;
                                    }
                                }
                            }
                            if owner_hit {
                                targets.sort();
                                targets.dedup();
                                graph.sites.insert(site_key, targets);
                                continue;
                            }
                            // Receiver → class:
                            let class: Option<String> = match receiver {
                                Operand::Var(r) => f.classes.get(r).cloned().or_else(|| {
                                    // Follow alias chains to an allocation.
                                    self.follow_alias_to_class(*r, f)
                                }),
                                _ => None,
                            };
                            // `this` receiver: the enclosing function's own
                            // name may be a qualified `Class.method`. A
                            // file-qualified name names no class.
                            let class = class.or_else(|| receiver::this_class_of(fname));

                            match class {
                                Some(c) => {
                                    let key = method_key(&c, resolved_method);
                                    if self.irs.contains_key(&key) {
                                        targets.push(CallTarget::Method {
                                            class: c,
                                            method: resolved_method.to_string(),
                                        });
                                    } else if !self
                                        .member_targets(fname, &members, &c, resolved_method)
                                        .is_empty()
                                    {
                                        // The class is known but its methods are
                                        // keyed by bare member name.
                                        targets.extend(
                                            self.member_targets(fname, &members, &c, resolved_method)
                                                .into_iter()
                                                .map(CallTarget::Function),
                                        );
                                    } else if self.irs.contains_key(resolved_method) {
                                        // Unqualified registration fallback. The
                                        // push makes the site internal, so no
                                        // external name can be observed here.
                                        targets.push(CallTarget::Function(
                                            resolved_method.to_string(),
                                        ));
                                    } else {
                                        external_name = Some(resolved_method.to_string());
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

        // ---- Step 4: callback (higher-order) edges --------------------------
        // For each internal call site passing a fn-ref Var at argument slot
        // `s`, where slot `s` of the callee is a called parameter, add an
        // edge to the referenced function, as an extra target on the site.
        let mut extra_targets: FxHashMap<(String, (usize, usize)), Vec<CallTarget>> =
            FxHashMap::default();

        for (fname, ir) in self.irs {
            let f = &facts[fname.as_str()];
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
    fn follow_alias_to_fn(&self, v: VarId, f: &FnFacts) -> Option<String> {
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

    /// Follow `v`'s alias chain to a class allocation, if any.
    fn follow_alias_to_class(&self, v: VarId, f: &FnFacts) -> Option<String> {
        let mut cur = v;
        let mut hops = 0;
        loop {
            if let Some(c) = f.classes.get(&cur) {
                return Some(c.clone());
            }
            let next = f.aliases.get(&cur)?;
            if *next == cur {
                return None;
            }
            if hops > 32 {
                crate::telemetry::Cap::CallgraphHops.record();
                return None;
            }
            cur = *next;
            hops += 1;
        }
    }

    /// Owners bound to `binding` in this scope, an enclosing scope, or the
    /// file's module scope.
    fn scope_owners_of(
        &self,
        scopes: &FxHashMap<String, FxHashMap<String, Vec<String>>>,
        fname: &str,
        binding: &str,
    ) -> Vec<String> {
        let mut owners: Vec<String> = Vec::new();
        let mut cur = Some(fname.to_string());
        for _ in 0..32 {
            let Some(scope) = cur else { break };
            if let Some(found) = scopes.get(&scope).and_then(|m| m.get(binding)) {
                owners.extend(found.iter().cloned());
            }
            cur = self.irs.get(&scope).and_then(|ir| ir.enclosing_fn.clone());
        }
        if owners.is_empty() {
            let file = self.fn_file.and_then(|m| m.get(fname));
            for (scope, m) in scopes {
                if !is_module_scope(scope) {
                    continue;
                }
                if self.fn_file.and_then(|fm| fm.get(scope)) != file {
                    continue;
                }
                if let Some(found) = m.get(binding) {
                    owners.extend(found.iter().cloned());
                }
            }
        }
        owners.sort();
        owners.dedup();
        owners
    }

    /// The program function a binding holds, through the scope chain or the
    /// file's module scope.
    fn scoped_fn(
        &self,
        scopes: &FxHashMap<String, FxHashMap<String, Option<String>>>,
        fname: &str,
        binding: &str,
    ) -> Option<String> {
        let mut cur = Some(fname.to_string());
        for _ in 0..32 {
            let Some(scope) = cur else { break };
            if let Some(found) = scopes.get(&scope).and_then(|m| m.get(binding)) {
                return found.clone();
            }
            // A scope that declares the name itself shadows every outer
            // binding: a parameter named like a factory's result is not it.
            if self.irs.get(&scope).is_some_and(|ir| defines_name(ir, binding)) {
                return None;
            }
            cur = self.irs.get(&scope).and_then(|ir| ir.enclosing_fn.clone());
        }
        let file = self.fn_file.and_then(|m| m.get(fname));
        for (scope, m) in scopes {
            if !is_module_scope(scope) || self.fn_file.and_then(|fm| fm.get(scope)) != file {
                continue;
            }
            if let Some(found) = m.get(binding) {
                return found.clone();
            }
        }
        None
    }

    /// Program keys defining `member` on `owner`, preferring the caller's own
    /// file when several files declare the same owner name. A receiver is
    /// matched to an owner by name, so the owner must be a class or binding
    /// the program declares - never a bare method name.
    fn member_targets(
        &self,
        fname: &str,
        members: &FxHashMap<(String, String), Vec<String>>,
        owner: &str,
        member: &str,
    ) -> Vec<String> {
        let Some(keys) = members.get(&(owner.to_string(), member.to_string())) else {
            return Vec::new();
        };
        let caller_file = self.fn_file.and_then(|m| m.get(fname));
        let same_file: Vec<String> = keys
            .iter()
            .filter(|key| {
                caller_file.is_some() && self.fn_file.and_then(|m| m.get(*key)) == caller_file
            })
            .cloned()
            .collect();
        if same_file.is_empty() {
            keys.clone()
        } else {
            same_file
        }
    }

    /// The owner names a receiver either is written under or was produced by:
    /// its own root name, plus the constructor/factory that yielded it.
    fn receiver_owners(
        &self,
        fname: &str,
        ir: &FunctionIR,
        f: &FnFacts,
        returns_owner: &FxHashMap<String, String>,
        scope_owners: &FxHashMap<String, FxHashMap<String, Vec<String>>>,
        receiver: &Operand,
    ) -> Vec<String> {
        let Operand::Var(v) = receiver else {
            return Vec::new();
        };
        let mut owners: Vec<String> = Vec::new();
        if let Some(name) = ir.var_metadata.get(v).and_then(|m| m.source_name.as_deref())
            && name != "this"
            && !name.is_empty()
        {
            owners.push(name.to_string());
            // A name the program binds in this scope or an enclosing one (or
            // at file scope): the enclosing function that defines it names
            // the owner, through the same lexical chain closure edges use.
            owners.extend(self.scope_owners_of(scope_owners, fname, name));
        }
        // The value the receiver was copied from: `let d = Dao; d.run(..)`
        // reads the type's name, not the binding's.
        owners.extend(self.receiver_root_names(ir, f, receiver));
        owners.extend(produced_owners(f, returns_owner, *v));
        owners.sort();
        owners.dedup();
        owners
    }

    /// Every name the receiver is written under, following SSA alias copies
    /// back to the value it came from (`d = Dao`, `a = obj`).
    fn receiver_root_names(
        &self,
        ir: &FunctionIR,
        f: &FnFacts,
        receiver: &Operand,
    ) -> Vec<String> {
        let Operand::Var(v) = receiver else {
            return Vec::new();
        };
        let mut names: Vec<String> = Vec::new();
        let mut cur = *v;
        for _ in 0..32 {
            if let Some(name) = ir.var_metadata.get(&cur).and_then(|m| m.source_name.as_deref())
                && name != "this"
                && !name.is_empty()
            {
                names.push(name.to_string());
            }
            match f.aliases.get(&cur) {
                Some(next) if next != &cur => cur = *next,
                _ => break,
            }
        }
        names.sort();
        names.dedup();
        names
    }

    /// Program functions assigned to the member `member` of a receiver named
    /// `binding`, in this scope, an enclosing one, or the module.
    fn field_targets(
        &self,
        scopes: &FxHashMap<String, FxHashMap<(String, String), Vec<String>>>,
        fname: &str,
        binding: &str,
        member: &str,
    ) -> Vec<String> {
        let key = (binding.to_string(), member.to_string());
        let mut targets: Vec<String> = Vec::new();
        let mut cur = Some(fname.to_string());
        for _ in 0..32 {
            let Some(scope) = cur else { break };
            if let Some(found) = scopes.get(&scope).and_then(|m| m.get(&key)) {
                targets.extend(found.iter().cloned());
                break;
            }
            if self.irs.get(&scope).is_some_and(|ir| defines_name(ir, binding)) {
                break;
            }
            cur = self.irs.get(&scope).and_then(|ir| ir.enclosing_fn.clone());
        }
        if targets.is_empty() {
            let file = self.fn_file.and_then(|m| m.get(fname));
            for (scope, m) in scopes {
                if !is_module_scope(scope) || self.fn_file.and_then(|fm| fm.get(scope)) != file {
                    continue;
                }
                if let Some(found) = m.get(&key) {
                    targets.extend(found.iter().cloned());
                }
            }
        }
        targets.retain(|t| self.irs.contains_key(t));
        targets.sort();
        targets.dedup();
        targets
    }
}

/// The owner names a variable was produced by: the constructor or factory
/// whose call result it holds, followed through SSA alias copies.
fn produced_owners(
    f: &FnFacts,
    returns_owner: &FxHashMap<String, String>,
    var: VarId,
) -> Vec<String> {
    let mut owners = Vec::new();
    let mut cur = var;
    for _ in 0..32 {
        if let Some(callee) = f.call_results.get(&cur) {
            let owner = last_segment(callee).to_string();
            if let Some(next) = returns_owner.get(&owner) {
                owners.push(next.clone());
            }
            owners.push(owner);
            break;
        }
        match f.aliases.get(&cur) {
            Some(next) if next != &cur => cur = *next,
            _ => break,
        }
    }
    owners.sort();
    owners.dedup();
    owners
}

/// Per-scope binding → the owner that produced it, keyed by the scope's
/// function. A receiver read as a free variable inside a handler still
/// reaches its class or object (`const d = new Dao()` at file scope,
/// `d.get(..)` in a route), by the lexical chain closure edges use.
fn scope_binding_owners(
    irs: &FxHashMap<String, &FunctionIR>,
    facts: &FxHashMap<&str, FnFacts>,
    returns_owner: &FxHashMap<String, String>,
) -> FxHashMap<String, FxHashMap<String, Vec<String>>> {
    let mut index: FxHashMap<String, FxHashMap<String, Vec<String>>> = FxHashMap::default();
    for (name, ir) in irs {
        let Some(f) = facts.get(name.as_str()) else {
            continue;
        };
        let mut scope: FxHashMap<String, Vec<String>> = FxHashMap::default();
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let dest = match instr {
                    Instruction::Assign { dest, .. } => *dest,
                    Instruction::CallStatic {
                        dest: Some(dest), ..
                    } => *dest,
                    _ => continue,
                };
                let Some(binding) = ir.var_metadata.get(&dest).and_then(|m| m.source_name.clone())
                else {
                    continue;
                };
                if binding.is_empty() || binding == "this" {
                    continue;
                }
                let owners = produced_owners(f, returns_owner, dest);
                if !owners.is_empty() {
                    scope.entry(binding).or_default().extend(owners);
                }
            }
        }
        if !scope.is_empty() {
            for owners in scope.values_mut() {
                owners.sort();
                owners.dedup();
            }
            index.insert(name.clone(), scope);
        }
    }
    index
}

/// Per-scope function-pointer member stores, keyed by the scope's function:
/// `(receiver name, member) → the program functions assigned to it`.
fn scope_field_stores(
    facts: &FxHashMap<&str, FnFacts>,
) -> FxHashMap<String, FxHashMap<(String, String), Vec<String>>> {
    let mut index: FxHashMap<String, FxHashMap<(String, String), Vec<String>>> =
        FxHashMap::default();
    for (name, f) in facts {
        if f.field_fns.is_empty() {
            continue;
        }
        let mut scope: FxHashMap<(String, String), Vec<String>> = FxHashMap::default();
        for (key, targets) in &f.field_fns {
            let mut targets = targets.clone();
            targets.sort();
            targets.dedup();
            scope.insert(key.clone(), targets);
        }
        index.insert((*name).to_string(), scope);
    }
    index
}

/// `factory → the function its returned value refers to`, for a function
/// whose every return is a function reference: `def mk(): return get`
/// yields `get`.
fn returns_fn_index(
    irs: &FxHashMap<String, &FunctionIR>,
    facts: &FxHashMap<&str, FnFacts>,
) -> FxHashMap<String, String> {
    let mut index: FxHashMap<String, String> = FxHashMap::default();
    for (name, ir) in irs {
        let Some(f) = facts.get(name.as_str()) else {
            continue;
        };
        let mut fns: BTreeSet<String> = BTreeSet::new();
        let mut other_returns = false;
        for block in ir.blocks.values() {
            if let Terminator::Return { src: Some(Operand::Var(v)) } = &block.terminator {
                match resolve_fn_ref(f, *v) {
                    Some(target) => {
                        fns.insert(target);
                    }
                    None => other_returns = true,
                }
            } else if matches!(block.terminator, Terminator::Return { .. }) {
                other_returns = true;
            }
        }
        if !other_returns && fns.len() == 1 {
            index.insert(name.clone(), fns.into_iter().next().unwrap());
        }
    }
    index
}

/// Follow `var` through alias copies to a program-function reference.
fn resolve_fn_ref(f: &FnFacts, var: VarId) -> Option<String> {
    let mut cur = var;
    for _ in 0..32 {
        if let Some(fun) = f.fn_refs.get(&cur) {
            return Some(fun.clone());
        }
        match f.aliases.get(&cur) {
            Some(next) if next != &cur => cur = *next,
            _ => return None,
        }
    }
    None
}

/// Per-scope binding → the program function it holds, when a factory
/// returned that function and the binding was assigned its call result
/// (`g = mk()` with `def mk(): return get`).
fn scope_binding_fns(
    irs: &FxHashMap<String, &FunctionIR>,
    facts: &FxHashMap<&str, FnFacts>,
    returns_fn: &FxHashMap<String, String>,
) -> FxHashMap<String, FxHashMap<String, Option<String>>> {
    let mut index: FxHashMap<String, FxHashMap<String, Option<String>>> = FxHashMap::default();
    for (name, ir) in irs {
        let Some(f) = facts.get(name.as_str()) else {
            continue;
        };
        let mut scope: FxHashMap<String, Option<String>> = FxHashMap::default();
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let Instruction::Assign { dest, src } = instr else {
                    continue;
                };
                let Some(binding) = ir.var_metadata.get(dest).and_then(|m| m.source_name.clone())
                else {
                    continue;
                };
                let Operand::Var(src_var) = src else {
                    continue;
                };
                let inner = produced_fn(f, returns_fn, *src_var);
                if inner.is_some() {
                    scope.entry(binding).or_insert(inner);
                }
            }
        }
        if !scope.is_empty() {
            index.insert(name.clone(), scope);
        }
    }
    index
}

/// The program function a call result refers to, through a factory that
/// returns it.
fn produced_fn(
    f: &FnFacts,
    returns_fn: &FxHashMap<String, String>,
    var: VarId,
) -> Option<String> {
    let mut cur = var;
    for _ in 0..32 {
        if let Some(callee) = f.call_results.get(&cur) {
            return returns_fn.get(last_segment(callee)).cloned();
        }
        match f.aliases.get(&cur) {
            Some(next) if next != &cur => cur = *next,
            _ => return None,
        }
    }
    None
}

/// The module-scope IR of a file: `<module>`, or its file-qualified twin
/// when another file already owned the bare key.
fn is_module_scope(name: &str) -> bool {
    name == crate::module_scope::MODULE_SCOPE_FN
        || name.ends_with("::<module>")
}

/// Does this function bind `name` itself (a parameter, or a var it defines)?
/// A call to a file-scope binding must not resolve through the module when
/// the calling scope shadows the name.
fn defines_name(ir: &FunctionIR, name: &str) -> bool {
    ir.var_metadata.values().any(|m| {
        m.source_name.as_deref() == Some(name) && m.declared
    })
}

/// The program keys defining each `(owner, member)` pair, sorted.
fn member_index(irs: &FxHashMap<String, &FunctionIR>) -> FxHashMap<(String, String), Vec<String>> {
    let mut index: FxHashMap<(String, String), Vec<String>> = FxHashMap::default();
    for (name, ir) in irs {
        if let (Some(owner), Some(member)) = (&ir.member_owner, &ir.member_name) {
            index
                .entry((owner.clone(), member.clone()))
                .or_default()
                .push(name.clone());
        }
    }
    for keys in index.values_mut() {
        keys.sort();
        keys.dedup();
    }
    index
}

/// `function → owner of the value it yields`, for a function whose every
/// return is a call result: `def mk(): return Dao()` yields `Dao`. A
/// function with any other return shape is left out (no guess).
fn returns_owner_index(
    irs: &FxHashMap<String, &FunctionIR>,
    facts: &FxHashMap<&str, FnFacts>,
) -> FxHashMap<String, String> {
    let mut index: FxHashMap<String, String> = FxHashMap::default();
    for (name, ir) in irs {
        let Some(f) = facts.get(name.as_str()) else {
            continue;
        };
        let mut owners: BTreeSet<String> = BTreeSet::new();
        let mut other_returns = false;
        for block in ir.blocks.values() {
            match &block.terminator {
                Terminator::Return { src: Some(Operand::Var(v)) } => {
                    match f.call_results.get(v) {
                        Some(callee) => {
                            owners.insert(last_segment(callee).to_string());
                        }
                        None => other_returns = true,
                    }
                }
                Terminator::Return { .. } => other_returns = true,
                _ => {}
            }
        }
        if !other_returns && owners.len() == 1 {
            index.insert(name.clone(), owners.into_iter().next().unwrap());
        }
    }
    index
}

/// The unqualified name a call is written under: `a::b.Dao` → `Dao`.
fn last_segment(name: &str) -> &str {
    let name = name.rsplit("::").next().unwrap_or(name);
    name.rsplit('.').next().unwrap_or(name)
}

#[cfg(test)]
/// Assertions lifted from the doc examples of items that are now
/// crate-private; a doctest cannot see them.
mod doc_examples {
    #[test]
    fn doc_example_method_key() {
        use crate::graph::callgraph::{CallTarget, method_key};

        assert_eq!(method_key("User", "save"), "User.save");
        let t = CallTarget::Method {
            class: "User".into(),
            method: "save".into(),
        };
        assert_eq!(t.internal_key().as_deref(), Some("User.save"));
    }
}
