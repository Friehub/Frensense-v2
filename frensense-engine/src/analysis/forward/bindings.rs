// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

// ---------------------------------------------------------------------------
// Call-site bindings
// ---------------------------------------------------------------------------

/// One resolved call site inside a function.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
pub struct CallBinding {
    /// The call instruction's own node ([`NodeKey::role`] is `KeyRole::CallSite`).
    pub call_site: NodeKey,
    /// Indices of resolved callees in [`ProgramSvfg::functions`], sorted and
    /// deduped. Empty when every target is external/unresolved, dynamic
    /// dispatch and callbacks may resolve to several callees at once; the
    /// cross-edge installer links all of them (sound: any may run).
    /// Resolution comes from `callgraph` (aliases, receiver classes,
    /// higher-order callbacks); bare-name matching is the fallback.
    pub callees: Vec<usize>,
    /// Best-known callee name for diagnostics and external fact lookup
    /// (source/sink classification); `<indirect>` when unresolved.
    pub callee_name: String,
    /// The caller's receiver node, if this is a virtual call on a receiver.
    pub receiver: Option<NodeKey>,
    /// `(arg use-node key, arg index)`. Positional arguments indexed from 0.
    pub args: Vec<(NodeKey, usize)>,
    /// The caller's `ActualRet` def node, if the call has a destination.
    pub ret_node: Option<NodeKey>,
}

impl<'a> ProgramSvfg<'a> {
    // -----------------------------------------------------------------------
    // Step 1: discover call-site bindings
    // -----------------------------------------------------------------------

    pub(super) fn discover_bindings(&mut self, callgraph: &CallGraph) {
        for fi in 0..self.functions.len() {
            let ir = self.functions[fi].ir;
            let fname = self.functions[fi].name.clone();
            let mut bindings: Vec<CallBinding> = Vec::new();
            let mut receiver_alias: FxHashMap<VarId, VarId> = FxHashMap::default();
            let mut arg_slots: FxHashMap<NodeKey, (usize, crate::graph::svfg::ArgSlot)> =
                FxHashMap::default();

            let mut block_ids: Vec<BlockId> = ir.blocks.keys().copied().collect();
            block_ids.sort_by_key(|b| b.0);

            for &block in &block_ids {
                let bdata = &ir.blocks[&block];
                for (idx, instr) in bdata.instructions.iter().enumerate() {
                    // Call-shape extraction. `CallPointer` sites participate
                    // when the callgraph resolved them (aliases, callbacks);
                    // unresolved ones keep the sound local pass-through
                    // fallback instead of a binding.
                    let (callee_name, receiver, args, dest): (
                        String,
                        Option<&Operand>,
                        &Vec<Operand>,
                        Option<VarId>,
                    ) = match instr {
                        Instruction::CallStatic {
                            func, args, dest, ..
                        } => (func.clone(), None, args, *dest),
                        Instruction::CallVirtual {
                            method,
                            receiver,
                            args,
                            dest,
                            ..
                        } => (method.clone(), Some(receiver), args, *dest),
                        Instruction::CallPointer { args, dest, .. } => {
                            let targets = callgraph.targets_at(&fname, block.0, idx);
                            if targets.is_empty() {
                                continue; // unresolved indirect → sound fallback
                            }
                            let name = targets
                                .iter()
                                .find_map(|t| t.internal_key())
                                .unwrap_or_else(|| "<indirect>".to_string());
                            (name, None, args, *dest)
                        }
                        _ => continue,
                    };

                    let call_site = NodeKey::call_site(block, idx);
                    let mut bargs: Vec<(NodeKey, usize)> = Vec::new();
                    let recv_node = if let Some(Operand::Var(r)) = receiver {
                        Some(NodeKey::instr(block, idx, *r))
                    } else {
                        None
                    };
                    let is_higher_order = matches!(
                        callee_name.as_str(),
                        "map"
                            | "and_then"
                            | "then"
                            | "flatMap"
                            | "flat_map"
                            | "forEach"
                            | "for_each"
                            | "filter"
                    );
                    if is_higher_order && let Some(r_node) = recv_node {
                        bargs.push((r_node, 0));
                    }
                    for (slot, a) in args.iter().enumerate() {
                        if let Operand::Var(v) = a {
                            let s = slot + usize::from(is_higher_order);
                            bargs.push((NodeKey::instr(block, idx, *v), s));
                        }
                    }
                    let ret_node = dest.map(|d| NodeKey::instr(block, idx, d));

                    // Resolve targets: callgraph first (aliases, class-
                    // qualified methods, callbacks), bare-name fallback.
                    // A module-level data binding (`const pkg =
                    // require("pkg")`) is not a callable: `pkg(req)` calls
                    // into the library. Resolving it here gave the site an
                    // empty parameter list and a vacuous summary, whose
                    // pass-through suppression deleted the only taint edge
                    // out of a `require` binding - every such call read
                    // Unknown while the same call to an undefined global
                    // propagated fine.
                    let mut callees: Vec<usize> = callgraph
                        .targets_at(&fname, block.0, idx)
                        .iter()
                        .filter_map(|t| t.internal_key())
                        .filter_map(|k| self.func_index.get(&k).copied())
                        .filter(|&gi| !self.functions[gi].ir.is_static_data)
                        .collect();
                    // A builtin method name (`m.get(k)`, `buf.write(s)`) on an
                    // unresolved receiver is the standard library's, never a
                    // program function that happens to share the bare name.
                    // The table is language mechanism, so it lives in
                    // frensense-lang beside the grammar specs - not here and
                    // not in the pack (packgen owns sink vocabulary).
                    let builtin_verb =
                        receiver.is_some() && frensense_lang::is_container_verb(&callee_name);
                    if callees.is_empty()
                        && !builtin_verb
                        && let Some(gi) = self.func_index.get(&callee_name).copied()
                        && !self.functions[gi].ir.is_static_data
                    {
                        callees.push(gi);
                    }
                    callees.sort_unstable();
                    callees.dedup();

                    // `fn.call(thisArg, ...)` / `fn.apply(thisArg, [..])`:
                    // argument 0 is the receiver, not a formal. Every real
                    // argument moves down one slot, and the receiver offset
                    // the cross-edge installer applies then lands it on the
                    // callee's first non-receiver formal.
                    // An event dispatch site (`bus.emit("x", v)`) names the
                    // event first and passes it to the handler from its first
                    // formal: the event name is not an argument.
                    if matches!(
                        callee_name.as_str(),
                        "call" | "apply" | "emit" | "trigger" | "dispatch"
                    ) {
                        for (_, slot) in &mut bargs {
                            *slot = slot.saturating_sub(1);
                        }
                    }

                    // A callee that returns its own receiver keeps the
                    // object: `qb.setCommand(x).build()` calls `build` on the
                    // same object `setCommand` wrote.
                    if let (Some(dest), Some(Operand::Var(r))) = (dest, receiver)
                        && callees.iter().any(|&gi| {
                            self.functions
                                .get(gi)
                                .is_some_and(|e| returns_param_zero(e.ir))
                        })
                    {
                        receiver_alias.insert(dest, *r);
                    }

                    bindings.push(CallBinding {
                        call_site,
                        callees,
                        callee_name,
                        receiver: recv_node,
                        args: bargs,
                        ret_node,
                    });
                    let bi = bindings.len() - 1;
                    if let Some(r) = bindings[bi].receiver {
                        arg_slots.insert(r, (bi, crate::graph::svfg::ArgSlot::Receiver));
                    }
                    for (k, s) in &bindings[bi].args {
                        if let Some(slot) = crate::graph::svfg::ArgSlot::from_index(*s) {
                            arg_slots.insert(*k, (bi, slot));
                        }
                    }
                }
            }

            if let Some(entry) = self.functions.get_mut(fi) {
                entry.bindings = bindings;
                entry.arg_slots = arg_slots;
                entry.receiver_alias = receiver_alias;
            }
        }
    }
}

/// True when the function returns its first formal (its receiver) on some
/// path, following the copies that formal goes through.
fn returns_param_zero(ir: &FunctionIR) -> bool {
    let Some(&recv) = ir.parameters.first() else {
        return false;
    };
    let mut roots: FxHashSet<VarId> = FxHashSet::from_iter([recv]);
    loop {
        let mut grew = false;
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                if let Instruction::Assign {
                    dest,
                    src: Operand::Var(src),
                } = instr
                    && roots.contains(src)
                    && roots.insert(*dest)
                {
                    grew = true;
                }
            }
        }
        if !grew {
            break;
        }
    }
    ir.blocks.values().any(|blk| {
        matches!(
            &blk.terminator,
            Terminator::Return {
                src: Some(Operand::Var(v)),
            } if roots.contains(v)
        )
    })
}
