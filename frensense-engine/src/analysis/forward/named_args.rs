// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Keyword arguments: `execute_runner(cmd=v)` with
//! `def execute_runner(**kwargs)`.
//!
//! The caller writes one named argument, so no formal of the callee lines up
//! with it by position. The callee reads it back as `kwargs.get('cmd')`. The
//! value reaches the read only if the name links the two sides: this pass
//! joins every named argument to the keyed read in the callee that names it.
//!
//! Only a name that does NOT match the formal at that slot can be a splat
//! entry: a matching name is an ordinary keyword bind, which positional
//! parameter passing already covers.

use super::edges::sort_dedup_edges;
use super::heap_model::{ObjectRoot, object_roots};
use super::*;

impl ProgramSvfg<'_> {
    /// Join `f(cmd=v)` to `kwargs.get('cmd')` inside the callee.
    pub(super) fn install_named_arg_edges(&mut self) {
        let mut new_edges: Vec<super::heap_model::CrossEdge> = Vec::new();

        for fi in 0..self.functions.len() {
            let Some(entry) = self.functions.get(fi) else {
                continue;
            };
            let ir = entry.ir;
            let bindings = entry.bindings.clone();
            for b in &bindings {
                let Some(instr) = b.call_site.instruction(ir) else {
                    continue;
                };
                let Some(idx) = b.call_site.instr_idx else {
                    continue;
                };
                let (args, names) = match instr {
                    Instruction::CallStatic {
                        args, arg_names, ..
                    }
                    | Instruction::CallVirtual {
                        args, arg_names, ..
                    } => (args, arg_names),
                    _ => continue,
                };

                for (pos, arg) in args.iter().enumerate() {
                    let Some(name) = names.get(pos).filter(|n| !n.is_empty()) else {
                        continue;
                    };
                    let Operand::Var(value) = arg else {
                        continue;
                    };
                    let arg_key = NodeKey::instr(b.call_site.block, idx, *value);

                    for &gi in &b.callees {
                        let Some(callee_ir) = self.functions.get(gi).map(|e| e.ir) else {
                            continue;
                        };
                        // The formal at this position: a matching name is an
                        // ordinary keyword bind, not a splat entry.
                        if callee_ir
                            .parameters
                            .get(pos)
                            .and_then(|p| callee_ir.var_metadata.get(p))
                            .and_then(|m| m.source_name.as_deref())
                            == Some(name.as_str())
                        {
                            continue;
                        }
                        for node in keyed_reads(callee_ir, pos, name) {
                            new_edges.push(((fi, arg_key), (gi, node)));
                        }
                    }
                }
            }
        }

        for ((ff, fk), (tf, tk)) in new_edges {
            self.cross_edges.entry((ff, fk)).or_default().push((tf, tk));
        }
        for edges in self.cross_edges.values_mut() {
            sort_dedup_edges(edges);
        }
    }
}

/// The destination nodes of `param.get('name')` reads on the formal at
/// `slot`, in a deterministic block and instruction order.
fn keyed_reads(ir: &FunctionIR, slot: usize, name: &str) -> Vec<NodeKey> {
    if ir.parameters.get(slot).is_none() {
        return Vec::new();
    }
    let roots = object_roots(ir);
    let mut out = Vec::new();
    let mut block_ids: Vec<BlockId> = ir.blocks.keys().copied().collect();
    block_ids.sort_by_key(|b| b.0);
    for bid in block_ids {
        let Some(block) = ir.blocks.get(&bid) else {
            continue;
        };
        for (idx, instr) in block.instructions.iter().enumerate() {
            let (receiver, args, dest) = match instr {
                Instruction::CallVirtual {
                    method,
                    receiver: Operand::Var(receiver),
                    args,
                    dest: Some(dest),
                    ..
                } if method == "get" => (*receiver, args, *dest),
                _ => continue,
            };
            let Some(Operand::StringLiteral(key)) = args.first() else {
                continue;
            };
            if key.trim_matches(['\'', '"']) != name {
                continue;
            }
            // A copy of the formal answers for it (`kw = kwargs`).
            if roots.get(&receiver).copied() != Some(ObjectRoot::Param(slot)) {
                continue;
            }
            out.push(NodeKey::instr(bid, idx, dest));
        }
    }
    out
}
