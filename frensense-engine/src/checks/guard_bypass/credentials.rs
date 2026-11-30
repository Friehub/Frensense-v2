// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Credential hashing policy: a fast digester on a plaintext password.

use super::uses::only_used_in_comparison;
use crate::analysis::taint::facts::FactTable;
use crate::checks::CheckerFinding;
use crate::checks::Provenance;
use crate::checks::last_segment;
use crate::ir::function::{FunctionIR, Instruction, Operand, VarId};

/// Rule 2: credential hashing policy. A call named like a hasher whose
/// argument is (or resolves to) a parameter named like a plaintext password
/// fires the weak-credential-storage rule. Mechanism only: whether the
/// wrapped implementation is acceptable is exactly what corpus facts
/// (wrapper→primitive mappings) refine.
#[cfg(test)]
pub(crate) fn check_credentials(ir: &FunctionIR, facts: &FactTable) -> Vec<CheckerFinding> {
    check_credentials_in(ir, facts, &[])
}

/// [`check_credentials`] with the scanned program's functions in view. A
/// call that resolves to a function the program itself defines
/// (`HashPassword(pw)` wrapping a KDF) is not judged at the call site: the
/// wrapper's own body is checked on its own, and that is where a weak
/// primitive would show.
pub(crate) fn check_credentials_in(
    ir: &FunctionIR,
    facts: &FactTable,
    program: &[&FunctionIR],
) -> Vec<CheckerFinding> {
    let defined: rustc_hash::FxHashSet<&str> = program
        .iter()
        .map(|f| {
            let n = f.name.as_str();
            n.rsplit(['.', ':']).next().unwrap_or(n)
        })
        .collect();
    let mut findings = Vec::new();
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            let (callee, args, dest) = match instr {
                Instruction::CallVirtual {
                    method, args, dest, ..
                }
                | Instruction::CallStatic {
                    func: method,
                    args,
                    dest,
                    ..
                } => (method, args, dest.as_ref()),
                _ => continue,
            };
            let seg = last_segment(callee);
            let Some(mut cred_prov) = facts.credential_sink(seg) else {
                continue;
            };
            if defined.contains(seg) && !matches!(instr, Instruction::CallVirtual { .. }) {
                continue;
            }
            // A credential hashed through a password-hashing library
            // (`bcrypt.hash(pw)`, `password_hash.hash(pw)`) is the intended
            // use; the library name is on the call's receiver or in a
            // dotted callee path.
            let recv_root = match instr {
                Instruction::CallVirtual {
                    receiver: Operand::Var(r),
                    ..
                } => FactTable::receiver_root(ir, *r),
                _ => callee.split('.').next().map(str::to_string),
            };
            if let Some(root) = recv_root {
                let root = root.to_ascii_lowercase();
                if facts
                    .kdf_receiver_hints
                    .iter()
                    .any(|h| root.contains(h.as_str()))
                {
                    continue;
                }
            }
            let cred_arg = args.iter().any(|a| match a {
                Operand::Var(v) => ir
                    .var_metadata
                    .get(v)
                    .and_then(|m| m.source_name.clone())
                    .map(|n| {
                        let l = n.to_ascii_lowercase();
                        let matched = facts.credential_param(&l);
                        if matched == Some(Provenance::Learned) {
                            cred_prov = Provenance::Learned;
                        }
                        matched.is_some()
                    })
                    .unwrap_or(false),
                _ => false,
            });
            if cred_arg {
                // Verification shape: the digest result is only compared
                // against a stored value (`hash(pw) !== stored`), never
                // stored or passed on - checking a password is not a KDF
                // storage violation.
                if let Some(d) = dest
                    && only_used_in_comparison(ir, *d)
                {
                    continue;
                }
                let span = dest
                    .and_then(|d| ir.var_metadata.get(d))
                    .and_then(|m| m.byte_range);
                findings.push(CheckerFinding {
                    provenance: cred_prov,
                    function: ir.name.clone(),
                    rule: frensense_lang::rules::CREDENTIAL_KDF_POLICY.to_string(),
                    message: String::new(),
                    params: vec![("seg", seg.to_string())],
                    span,
                    severity: String::new(),
                });
            }
        }
    }
    findings
}

/// Resolve `var` to the allocation it (transitively) binds through `Assign`
/// copies - `const a = [..]` lowers to `Allocate` + a binding copy, and the
/// allowlist collections are constructed from their stored elements.
pub(crate) fn allocation_of(ir: &FunctionIR, mut var: VarId) -> Option<VarId> {
    for _ in 0..8 {
        let mut next = None;
        'blocks: for blk in ir.blocks.values() {
            for instr in &blk.instructions {
                let dest = match instr {
                    Instruction::Assign { dest, .. }
                    | Instruction::Allocate { dest, .. }
                    | Instruction::Cast { dest, .. }
                    | Instruction::CallStatic {
                        dest: Some(dest), ..
                    }
                    | Instruction::CallVirtual {
                        dest: Some(dest), ..
                    }
                    | Instruction::BinaryOp { dest, .. }
                    | Instruction::UnaryOp { dest, .. } => dest,
                    _ => continue,
                };
                if *dest != var {
                    continue;
                }
                match instr {
                    Instruction::Allocate { .. } => return Some(var),
                    Instruction::Assign {
                        src: Operand::Var(v),
                        ..
                    } => {
                        next = Some(*v);
                        break 'blocks;
                    }
                    _ => return None,
                }
            }
        }
        var = next?;
    }
    None
}
