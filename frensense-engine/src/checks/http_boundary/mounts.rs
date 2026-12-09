// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `mod.rs` to keep that module readable.

use super::*;

/// Every variable that names the same object as `var` through plain
/// assignments, in either direction.
pub(super) fn aliases(ir: &FunctionIR, var: VarId) -> Vec<VarId> {
    let mut group = vec![var];
    // Each pass can add at most one link; the bound keeps a malformed cycle
    // from spinning.
    for _ in 0..8 {
        let mut grew = false;
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let Instruction::Assign { dest, src } = ins else {
                    continue;
                };
                let Operand::Var(other) = src else {
                    continue;
                };
                if group.contains(dest) && !group.contains(other) {
                    group.push(*other);
                    grew = true;
                }
                if group.contains(other) && !group.contains(dest) {
                    group.push(*dest);
                    grew = true;
                }
            }
        }
        if !grew {
            break;
        }
    }
    group
}
/// The path and method a client call puts in an options object
/// (`{ url: "/api/users", method: "POST" }`).
///
/// The `url` key is what the shape is keyed by: generated SDKs (hey-api,
/// openapi-typescript-codegen, orval) all pass the request as one object, and a
/// local absolute `url` in one is a request the project makes. `path` is
/// deliberately not read - client-side routers take `{ path }` too.
pub(super) fn options_request(
    ir: &FunctionIR,
    args: &[Operand],
) -> Option<(String, Option<String>)> {
    let mut url: Option<String> = None;
    let mut method: Option<String> = None;
    for arg in args {
        let Operand::Var(var) = arg else {
            continue;
        };
        // The object may reach the call through copies (`v = obj`, or the
        // reverse when lowering hands the literal a name first), so every
        // variable in its assignment group is treated as one object.
        let group = aliases(ir, *var);
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let Instruction::StoreField {
                    base, field, src, ..
                } = ins
                else {
                    continue;
                };
                if !group.contains(base) {
                    continue;
                }
                match field.as_str() {
                    "url" | "uri" if url.is_none() => {
                        if let Some(path) = path_pattern(ir, src) {
                            url = Some(path);
                        }
                    }
                    "method" if method.is_none() => {
                        if let Operand::StringLiteral(text) = src {
                            method = Some(unquote(text).to_ascii_uppercase());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    url.map(|url| (url, method))
}
/// Receiver names, so a method call can be compared against a dotted
/// vocabulary entry (`axios.get`).
pub(super) fn receiver_names(ir: &FunctionIR) -> FxHashMap<VarId, String> {
    let mut names: FxHashMap<VarId, String> = FxHashMap::default();
    for var in &ir.parameters {
        if let Some(meta) = ir.var_metadata.get(var)
            && let Some(name) = &meta.source_name
        {
            names.insert(*var, name.clone());
        }
    }
    for block in ir.blocks.values() {
        for ins in &block.instructions {
            if let Instruction::LoadGlobal { dest, name, .. } = ins {
                names.insert(*dest, name.clone());
            }
        }
    }
    names
}
/// Mount prefixes one program declares, from its own call instructions.
///
/// This is the only way a root-registered route (`@router.get("/{id}")` on a
/// router mounted with `prefix="/items"`) can be joined at all: the mount is
/// not part of the registration, and it may sit in another file of the same
/// project. The set stays bounded - every candidate is a path the project
/// itself writes - so a request still has to carry that literal to match.
pub(super) fn mount_prefixes(irs: &[&FunctionIR]) -> Vec<String> {
    let mut mounts = Vec::new();
    for ir in irs {
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let (callee, args, arg_names) = match ins {
                    Instruction::CallStatic {
                        func,
                        args,
                        arg_names,
                        ..
                    } => (func, args, arg_names),
                    Instruction::CallVirtual {
                        method,
                        args,
                        arg_names,
                        ..
                    } => (method, args, arg_names),
                    _ => continue,
                };
                let mount_call = is_mount_callee(callee);
                for (index, arg) in args.iter().enumerate() {
                    let Operand::StringLiteral(text) = arg else {
                        continue;
                    };
                    // Either the callee mounts (`include_router`, `use`,
                    // `Group`) or the call names a prefix keyword, which is
                    // how a router is built already mounted
                    // (`APIRouter(prefix="/items")`, `Blueprint(url_prefix=)`).
                    let keyword = arg_names
                        .get(index)
                        .map(|name| name.to_ascii_lowercase())
                        .unwrap_or_default();
                    if !mount_call && !keyword.contains("prefix") {
                        continue;
                    }
                    let prefix = unquote(text);
                    // `/` mounts nothing (`app.use("/", r)` is the root
                    // middleware case) and a URL is not a prefix.
                    if prefix.len() > 1 && local_path(prefix) && !mounts.iter().any(|m| m == prefix)
                    {
                        mounts.push(prefix.to_string());
                    }
                }
            }
        }
    }
    mounts
}
/// Is this callee a router mount?
pub(super) fn is_mount_callee(callee: &str) -> bool {
    let last = last_segment(callee).to_ascii_lowercase();
    MOUNT_CALLS.contains(&last.as_str())
}
