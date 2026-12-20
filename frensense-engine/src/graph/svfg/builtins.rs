// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! C buffer mutators as memory writes: `strcpy(dst, src)` and the sibling
//! builtins write through their destination argument, so a later read through
//! the same object must see the source argument.
//!
//! Split out of `svfg.rs` to keep that file under its size limit.

use super::*;

impl<'a> SvfgBuilder<'a> {
    /// Model C buffer-mutator calls as writes into their destination object.
    /// The slots come from the generated/default pack so the IR mechanism
    /// stays vocabulary-free. This is deliberately restricted to known
    /// buffer builtins and local post-call reads, rather than connecting every
    /// call argument to every variable in the function.
    pub(super) fn connect_buffer_builtin_edges(&mut self, block_ids: &[BlockId]) {
        if !matches!(self.ir.language.as_str(), "c" | "cpp") || self.buffer_builtins.is_empty() {
            return;
        }

        let mut writes: Vec<(BlockId, usize, VarId, NodeKey)> = Vec::new();
        for &block_id in block_ids {
            let block = &self.ir.blocks[&block_id];
            for (idx, instr) in block.instructions.iter().enumerate() {
                let (name, args) = match instr {
                    Instruction::CallStatic { func, args, .. } => (func.as_str(), args),
                    Instruction::CallVirtual { method, args, .. } => (method.as_str(), args),
                    _ => continue,
                };
                let last = name.rsplit(['.', ':']).next().unwrap_or(name);
                let Some(spec) = self.buffer_builtins.iter().find(|spec| spec.name == last) else {
                    continue;
                };
                let Some(dst_idx) = spec.dst_arg else {
                    continue;
                };
                let Some(Operand::Var(dst)) = args.get(dst_idx) else {
                    continue;
                };
                // `strcpy(buf + len, ...)`, `memcpy(&buf[0], ...)`, `(char *)buf`:
                // the written object is the base variable, not the
                // pointer-arithmetic temporary the argument lowered to.
                let dst = Self::strip_pointer_arithmetic(self.ir, *dst);
                let dst = &dst;
                let Some(src_idx) = spec.src_arg else {
                    continue;
                };
                let Some(Operand::Var(src)) = args.get(src_idx) else {
                    continue;
                };
                // Reuse the call argument use node as the source of the
                // mutation edge. The call's regular argument→return edge
                // remains unchanged; only destination reads receive this
                // write's source taint.
                writes.push((block_id, idx, *dst, NodeKey::instr(block_id, idx, *src)));
            }
        }
        if writes.is_empty() {
            return;
        }

        // Two temps for the same field path (`rb.slots[3].payload` lowered
        // once for the write, once for the later read) are different
        // variables, and the alias analysis does not track struct paths.
        let mut load_defs: FxHashMap<VarId, (VarId, String)> = FxHashMap::default();
        for block in self.ir.blocks.values() {
            for instr in &block.instructions {
                if let Instruction::LoadField {
                    dest, base, field, ..
                } = instr
                {
                    load_defs.insert(*dest, (*base, field.clone()));
                }
            }
        }
        let field_path = |v: VarId| -> (VarId, Vec<String>) {
            let mut fields = Vec::new();
            let mut cur = v;
            for _ in 0..32 {
                match load_defs.get(&cur) {
                    Some((base, field)) => {
                        fields.push(field.clone());
                        cur = *base;
                    }
                    None => break,
                }
            }
            fields.reverse();
            (cur, fields)
        };

        // Cache reachability from each call block so branches after the
        // write are included without adding a whole-program O(writes*blocks)
        // traversal for each use.
        let mut reachable: FxHashMap<BlockId, FxHashSet<BlockId>> = FxHashMap::default();
        for &block_id in block_ids {
            let block = &self.ir.blocks[&block_id];
            for (idx, instr) in block.instructions.iter().enumerate() {
                let args = match instr {
                    Instruction::CallStatic { args, .. }
                    | Instruction::CallVirtual { args, .. }
                    | Instruction::CallPointer { args, .. } => args,
                    _ => continue,
                };
                for (write_block, write_idx, written_dst, src_use) in &writes {
                    let ordered_after = if block_id == *write_block {
                        idx > *write_idx
                    } else {
                        reachable
                            .entry(*write_block)
                            .or_insert_with(|| self.reachable_blocks(*write_block))
                            .contains(&block_id)
                    };
                    if !ordered_after {
                        continue;
                    }
                    for arg in args {
                        let Operand::Var(arg_var) = arg else {
                            continue;
                        };
                        if self.may_alias_cached(*written_dst, *arg_var)
                            || (!field_path(*written_dst).1.is_empty()
                                && field_path(*written_dst) == field_path(*arg_var))
                        {
                            self.graph.add_typed_edge(
                                *src_use,
                                NodeKey::instr(block_id, idx, *arg_var),
                                EdgeClass::BufferBuiltin,
                            );
                        }
                    }
                }
            }
        }
    }

    /// Follow `p + n`, `p - n`, `&p[i]` and casts from a temporary back to the
    /// variable naming the object. Stops at the first definition that is not
    /// one of these, so a pointer loaded from memory stays itself.
    fn strip_pointer_arithmetic(ir: &FunctionIR, mut v: VarId) -> VarId {
        for _ in 0..8 {
            let mut next = None;
            'search: for blk in ir.blocks.values() {
                for instr in &blk.instructions {
                    match instr {
                        Instruction::BinaryOp {
                            dest,
                            op,
                            lhs: Operand::Var(base),
                            ..
                        } if *dest == v && matches!(op.as_str(), "+" | "-" | "concat") => {
                            next = Some(*base);
                            break 'search;
                        }
                        Instruction::Cast {
                            dest,
                            src: Operand::Var(base),
                            ..
                        }
                        | Instruction::AddressOf { dest, src: base }
                            if *dest == v =>
                        {
                            next = Some(*base);
                            break 'search;
                        }
                        _ => {}
                    }
                }
            }
            match next {
                Some(n) => v = n,
                None => break,
            }
        }
        v
    }
}
