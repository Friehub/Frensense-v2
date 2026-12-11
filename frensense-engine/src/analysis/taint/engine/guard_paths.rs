// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Guard entries keyed by member path, not by variable.
//!
//! The guard test and the sink read the same member expression, and the
//! lowering gives each read its own temporary: `isValid(req.body.x)` then
//! `eval(req.body.x)` guards two different variables. Copying each guarded
//! path's entries onto every read of that path closes that gap.
//!
//! Split out of `guard.rs` to keep that file under its size limit.

use crate::ir::function::*;
use rustc_hash::FxHashMap;

use super::guard::GuardEntry;

/// One member read in the function: `dest = base.field`.
struct MemberRead {
    dest: VarId,
    base: VarId,
    field: String,
}

/// A guard's member path and the entries registered for it.
struct GuardedMember {
    root: VarId,
    path: Vec<String>,
    entries: Vec<GuardEntry>,
}

/// Copy each guarded member path's entries onto every other read of the path.
pub(super) fn copy_member_paths(ir: &FunctionIR, guards: &mut FxHashMap<VarId, Vec<GuardEntry>>) {
    let mut loads: Vec<MemberRead> = Vec::new();
    for blk in ir.blocks.values() {
        for instr in &blk.instructions {
            if let Instruction::LoadField {
                dest, base, field, ..
            } = instr
            {
                loads.push(MemberRead {
                    dest: *dest,
                    base: *base,
                    field: field.clone(),
                });
            }
        }
    }
    let path_of = |v: VarId| -> Option<(VarId, Vec<String>)> {
        let mut fields: Vec<String> = Vec::new();
        let mut cur = v;
        let mut read_any = false;
        for _ in 0..32 {
            match loads.iter().find(|read| read.dest == cur) {
                Some(read) => {
                    fields.push(read.field.clone());
                    cur = read.base;
                    read_any = true;
                }
                None => break,
            }
        }
        read_any.then(|| {
            fields.reverse();
            (cur, fields)
        })
    };
    let guarded: Vec<GuardedMember> = guards
        .iter()
        .filter_map(|(&v, entries)| {
            let (root, path) = path_of(v)?;
            (!path.is_empty()).then(|| GuardedMember {
                root,
                path,
                entries: entries.clone(),
            })
        })
        .collect();
    for read in &loads {
        let Some((root, path)) = path_of(read.dest) else {
            continue;
        };
        if path.is_empty() {
            continue;
        }
        for guard in &guarded {
            if root == guard.root && path == guard.path {
                guards
                    .entry(read.dest)
                    .or_default()
                    .extend(guard.entries.iter().cloned());
            }
        }
    }
}
