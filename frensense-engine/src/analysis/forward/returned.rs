// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Value flow across a call boundary that no argument carries: a function
//! value passed as an argument, a container spread into the argument list, and
//! a container the callee allocated and returned.
//!
//! Split out of `edges.rs` so each pass keeps its own helpers beside it.

use super::*;
use super::edges::sort_dedup_edges;

/// The argument operands of the call at `call_site`, in source order.
fn site_args(ir: &FunctionIR, call_site: &NodeKey) -> Vec<Operand> {
    let Some(idx) = call_site.instr_idx else {
        return Vec::new();
    };
    let Some(block) = ir.blocks.get(&call_site.block) else {
        return Vec::new();
    };
    match block.instructions.get(idx) {
        Some(Instruction::CallStatic { args, .. })
        | Some(Instruction::CallVirtual { args, .. })
        | Some(Instruction::CallPointer { args, .. }) => args.clone(),
        _ => Vec::new(),
    }
}

/// Every `dest → src` copy the function performs.
fn copies(ir: &FunctionIR) -> Vec<(VarId, VarId)> {
    let mut out = Vec::new();
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            if let Instruction::Assign {
                dest,
                src: Operand::Var(src),
            } = instr
            {
                out.push((*dest, *src));
            }
        }
    }
    out
}

/// Field stores into any of `bases`, as `(field, src use node)`.
fn field_stores_into(ir: &FunctionIR, bases: &[VarId]) -> Vec<(String, NodeKey)> {
    let mut out = Vec::new();
    for block in ir.blocks.values() {
        for (idx, instr) in block.instructions.iter().enumerate() {
            if let Instruction::StoreField {
                base,
                field,
                src: Operand::Var(src),
                ..
            } = instr
                && bases.contains(&copies_of(ir, *base))
            {
                out.push((field.clone(), NodeKey::instr(block.id, idx, *src)));
            }
        }
    }
    out
}

/// The destination of every read of `field` through one of `bases`.
fn field_loads_of(ir: &FunctionIR, bases: &[VarId], field: &str) -> Vec<VarId> {
    let mut out = Vec::new();
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            if let Instruction::LoadField {
                dest,
                base,
                field: loaded,
                ..
            } = instr
                && loaded == field
                && bases.iter().any(|b| copies_of(ir, *base) == copies_of(ir, *b))
            {
                out.push(*dest);
            }
        }
    }
    out
}

/// The variable `var` is a copy of, following `Assign` chains.
pub(super) fn copies_of(ir: &FunctionIR, var: VarId) -> VarId {
    let mut cur = var;
    for _ in 0..8 {
        let mut next = None;
        'scan: for block in ir.blocks.values() {
            for instr in &block.instructions {
                if let Instruction::Assign {
                    dest,
                    src: Operand::Var(src),
                } = instr
                    && *dest == cur
                {
                    next = Some(*src);
                    break 'scan;
                }
            }
        }
        match next {
            Some(n) if n != cur => cur = n,
            _ => break,
        }
    }
    cur
}

/// `&v` inside `ir`: the variable whose address `v` holds.
fn address_of(ir: &FunctionIR, var: VarId) -> Option<VarId> {
    let var = copies_of(ir, var);
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            if let Instruction::AddressOf { dest, src } = instr
                && copies_of(ir, *dest) == var
            {
                return Some(*src);
            }
        }
    }
    None
}

impl<'a> ProgramSvfg<'a> {
    /// The names of the function values this call site passes as arguments:
    /// the extracted `<fn@N>` bodies, the same string the call graph uses as a
    /// callback target.
    pub(super) fn fn_ref_args(&self, fi: usize, call_site: &NodeKey) -> Vec<String> {
        let Some(fe) = self.functions.get(fi) else {
            return Vec::new();
        };
        site_args(fe.ir, call_site)
            .into_iter()
            .filter_map(|a| match a {
                Operand::StringLiteral(s) => Some(s),
                _ => None,
            })
            .collect()
    }

    /// Element stores into `var` inside function `fi`, as
    /// `(index, src use node)`, ascending by index.
    ///
    /// `const args = ["safe", t]; f(...args)` puts `t` at position 1 of the
    /// array, so the call's later formal slots are fed from the element stores
    /// rather than from the container.
    pub(super) fn element_stores(&self, fi: usize, var: VarId) -> Vec<(usize, NodeKey)> {
        let Some(fe) = self.functions.get(fi) else {
            return Vec::new();
        };
        let ir = fe.ir;
        // `const args = [...]; f(...args)`: the call reads a copy of the
        // allocated container, so follow the copy chain to the stores' base.
        let var = copies_of(ir, var);
        let mut out: Vec<(usize, NodeKey)> = Vec::new();
        let mut blocks: Vec<BlockId> = ir.blocks.keys().copied().collect();
        blocks.sort_by_key(|b| b.0);
        for block in blocks {
            let Some(data) = ir.blocks.get(&block) else {
                continue;
            };
            for (idx, instr) in data.instructions.iter().enumerate() {
                if let Instruction::StoreElement {
                    base,
                    index: Operand::IntLiteral(k),
                    src: Operand::Var(src),
                    ..
                } = instr
                    && *base == var
                    && *k >= 0
                {
                    out.push((*k as usize, NodeKey::instr(block, idx, *src)));
                }
            }
        }
        out.sort_by_key(|(k, _)| *k);
        out
    }

    /// Field flow out of a container the CALLEE allocated and returned.
    ///
    /// `function wrap(v) { return { data: v }; }` builds the object inside the
    /// callee and returns it: no argument carries it, so the field-sensitive
    /// heap pass has nothing to match and `wrap(x).data` read Unknown. Every
    /// field the callee stores on the returned container now feeds the
    /// caller's field reads of the call result.
    pub(super) fn install_returned_field_edges(&mut self) {
        for fi in 0..self.functions.len() {
            let Some(fe) = self.functions.get(fi) else {
                continue;
            };
            let bindings = fe.bindings.clone();
            for b in &bindings {
                let Some(ret) = b.ret_node else {
                    continue;
                };
                let Some(caller_fe) = self.functions.get(fi) else {
                    continue;
                };
                let caller_ir = caller_fe.ir;
                // The result and every copy of it the caller reads through.
                let mut result_vars: Vec<VarId> = vec![ret.var];
                for (dest, src) in copies(caller_ir) {
                    if result_vars.contains(&src) && !result_vars.contains(&dest) {
                        result_vars.push(dest);
                    }
                }
                for &gi in &b.callees {
                    if gi == fi {
                        continue;
                    }
                    let Some(callee_fe) = self.functions.get(gi) else {
                        continue;
                    };
                    let callee_ir = callee_fe.ir;
                    let returned: Vec<VarId> = callee_ir
                        .blocks
                        .values()
                        .filter_map(|blk| match &blk.terminator {
                            Terminator::Return {
                                src: Some(Operand::Var(v)),
                            } => Some(copies_of(callee_ir, *v)),
                            _ => None,
                        })
                        .collect();
                    if returned.is_empty() {
                        continue;
                    }
                    for (field, src_key) in field_stores_into(callee_ir, &returned) {
                        for load_var in field_loads_of(caller_ir, &result_vars, &field) {
                            let Some(&load_key) = caller_fe.def_site.get(&load_var) else {
                                continue;
                            };
                            self.cross_edges
                                .entry((gi, src_key))
                                .or_default()
                                .push((fi, load_key));
                        }
                    }
                }
            }
        }
        for edges in self.cross_edges.values_mut() {
            sort_dedup_edges(edges);
        }
    }

    /// C out-parameters: `void get(char **out) { *out = t; }` called as
    /// `get(&cmd); system(cmd);`.
    ///
    /// The callee writes the value through a parameter, not its return value,
    /// so no argument carries it back and the caller's `cmd` read Clean. When
    /// the caller passes an address, every store the callee makes through that
    /// slot feeds the addressed variable.
    pub(super) fn install_outparam_edges(&mut self) {
        for fi in 0..self.functions.len() {
            let Some(fe) = self.functions.get(fi) else {
                continue;
            };
            let caller_ir = fe.ir;
            let bindings = fe.bindings.clone();
            for b in &bindings {
                for &gi in &b.callees {
                    if gi == fi {
                        continue;
                    }
                    let Some(ge) = self.functions.get(gi) else {
                        continue;
                    };
                    let callee_ir = ge.ir;
                    let slot_offset = usize::from(b.receiver.is_some());
                    for (arg_key, slot) in &b.args {
                        let Some(&param_var) =
                            callee_ir.parameters.get(slot + slot_offset)
                        else {
                            continue;
                        };
                        let Some(addressed) = address_of(caller_ir, arg_key.var) else {
                            continue;
                        };
                        let param = copies_of(callee_ir, param_var);
                        for block in callee_ir.blocks.values() {
                            for (idx, instr) in block.instructions.iter().enumerate() {
                                let (base, src) = match instr {
                                    Instruction::StoreElement { base, src, .. }
                                    | Instruction::StoreField { base, src, .. } => (base, src),
                                    _ => continue,
                                };
                                let Operand::Var(src) = src else { continue };
                                if copies_of(callee_ir, *base) != param {
                                    continue;
                                }
                                let from = NodeKey::instr(block.id, idx, *src);
                                for node in fe.svfg.nodes.values() {
                                    if node.key.var == addressed {
                                        self.cross_edges
                                            .entry((gi, from))
                                            .or_default()
                                            .push((fi, node.key));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for edges in self.cross_edges.values_mut() {
            sort_dedup_edges(edges);
        }
    }

}
