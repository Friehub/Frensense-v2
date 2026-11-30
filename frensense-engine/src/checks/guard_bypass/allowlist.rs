// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Substring-containment guards and the allowlists they protect against.

use super::credentials::allocation_of;
use crate::analysis::taint::facts::FactTable;
use crate::checks::CheckerFinding;
use crate::checks::Provenance;
use crate::checks::last_segment;
use crate::ir::function::{FunctionIR, Instruction, Operand, Terminator, VarId};
use rustc_hash::FxHashSet;

/// Rule 1: substring-containment guard. Fires on `includes`/`indexOf` calls
/// where the receiver OR the argument is a function parameter named like a
/// URL/redirect target (`url`, `toUrl`, `redirect`, ...), the shape of an
/// allowlist validation over attacker input.
pub(crate) fn check(ir: &FunctionIR, facts: &FactTable) -> Vec<CheckerFinding> {
    let mut findings = Vec::new();
    let mut rule1_fired = false;
    let param_names: Vec<String> = ir
        .parameters
        .iter()
        .filter_map(|p| ir.var_metadata.get(p).and_then(|m| m.source_name.clone()))
        .collect();
    let has_url_param = param_names.iter().any(|n| {
        let l = n.to_ascii_lowercase();
        facts.url_param_hints.iter().any(|h| l.contains(h))
    });

    for block in ir.blocks.values() {
        for instr in &block.instructions {
            let (callee, recv, args, dest) = match instr {
                Instruction::CallVirtual {
                    method,
                    receiver,
                    args,
                    dest,
                    ..
                } => (method, Some(receiver), args, dest.as_ref()),
                Instruction::CallStatic {
                    func, args, dest, ..
                } => (func, None, args, dest.as_ref()),
                _ => continue,
            };
            let seg = last_segment(callee);
            let Some(guard_prov) = facts.containment_callee(seg) else {
                continue;
            };
            // URL-ish receiver (`url.includes(x)`) or URL-ish argument in a
            // function that also takes a URL parameter, the allowlist-guard
            // shape. Receiver name comes from var metadata when present.
            let recv_is_url = recv
                .and_then(|r| match r {
                    Operand::Var(v) => ir.var_metadata.get(v).and_then(|m| m.source_name.clone()),
                    _ => None,
                })
                .map(|n| {
                    let l = n.to_ascii_lowercase();
                    facts.url_param_hints.iter().any(|h| l.contains(h))
                })
                .unwrap_or(false);
            let arg_is_urlish = args.iter().any(|a| match a {
                Operand::Var(v) => ir
                    .var_metadata
                    .get(v)
                    .and_then(|m| m.source_name.clone())
                    .map(|n| {
                        let l = n.to_ascii_lowercase();
                        facts.url_arg_hints.iter().any(|h| l.contains(h))
                    })
                    .unwrap_or(false),
                _ => false,
            });
            // A containment test against a literal that is not URL-shaped
            // (`url.includes('?')`, `path.indexOf('/')`) checks for a
            // character, not an allowlisted origin. A URL-shaped literal
            // (`includes('https://trusted.example')`) is the vulnerable
            // shape and stays in scope.
            let literal_only =
                !args.is_empty() && args.iter().all(|a| !matches!(a, Operand::Var(_)));
            let urlish_literal = args.iter().any(|a| match a {
                Operand::StringLiteral(t) => facts
                    .url_literal_hints
                    .iter()
                    .any(|h| t.to_ascii_lowercase().contains(h.as_str())),
                _ => false,
            });
            if literal_only && !urlish_literal {
                continue;
            }
            if has_url_param && (recv_is_url || arg_is_urlish) {
                // The containment result must actually decide control flow
                // (feed a branch/switch condition or a returned predicate).
                // A value that gates nothing - discarded, only logged - is
                // not a guard, and neither is a statement-form call whose
                // result never exists.
                let Some(d) = dest else { continue };
                if !feeds_predicate(ir, *d) {
                    continue;
                }
                // One finding per function: every `includes(...)` call in
                // a dispatcher fires with the same rule+function identity,
                // flooding the report (7 advisories for
                // rateLimiter.detectService on one live repo).
                if rule1_fired {
                    continue;
                }
                rule1_fired = true;
                let span = ir.var_metadata.get(d).and_then(|m| m.byte_range);
                findings.push(CheckerFinding {
                    provenance: guard_prov,
                    function: ir.name.clone(),
                    rule: frensense_lang::rules::SUBSTRING_ALLOWLIST_GUARD.to_string(),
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

/// Forward def-use closure: does `dest` transitively decide control flow -
/// reach a `Branch`/`Switch` condition or a `Return` source? Bounded walk
/// (8 hops, visited-set) over instruction destinations and phi merges;
/// `false` means the value gates nothing.
fn feeds_predicate(ir: &FunctionIR, dest: VarId) -> bool {
    let mut seen: FxHashSet<VarId> = FxHashSet::default();
    seen.insert(dest);
    let mut frontier = vec![dest];
    for _ in 0..8 {
        if frontier.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for v in &frontier {
            for blk in ir.blocks.values() {
                match &blk.terminator {
                    Terminator::Branch {
                        cond: Operand::Var(c),
                        ..
                    }
                    | Terminator::Switch {
                        cond: Operand::Var(c),
                        ..
                    } if *c == *v => return true,
                    Terminator::Return {
                        src: Some(Operand::Var(s)),
                    } if *s == *v => return true,
                    _ => {}
                }
                for phi in &blk.phis {
                    if phi.incoming.iter().any(|(_, iv)| iv == v) && seen.insert(phi.dest) {
                        next.push(phi.dest);
                    }
                }
                for instr in &blk.instructions {
                    if uses_var(instr, *v)
                        && let Some(d) = instr.dest()
                        && seen.insert(d)
                    {
                        next.push(d);
                    }
                }
            }
        }
        frontier = next;
    }
    false
}

/// True when `instr` reads `v` in any operand position.
fn uses_var(instr: &Instruction, v: VarId) -> bool {
    let eq = |op: &Operand| matches!(op, Operand::Var(x) if *x == v);
    match instr {
        Instruction::Assign { src, .. }
        | Instruction::Cast { src, .. }
        | Instruction::UnaryOp { src, .. } => eq(src),
        Instruction::BinaryOp { lhs, rhs, .. } => eq(lhs) || eq(rhs),
        Instruction::LoadField { base, .. } => *base == v,
        Instruction::StoreField { base, src, .. } => *base == v || eq(src),
        Instruction::LoadElement { base, index, .. } => *base == v || eq(index),
        Instruction::StoreElement {
            base, index, src, ..
        } => *base == v || eq(index) || eq(src),
        Instruction::LoadGlobal { .. } | Instruction::Allocate { .. } => false,
        Instruction::StoreGlobal { src, .. } => eq(src),
        Instruction::CallStatic { args, .. } => args.iter().any(eq),
        Instruction::CallVirtual { receiver, args, .. } => eq(receiver) || args.iter().any(eq),
        Instruction::CallPointer { func_ptr, args, .. } => eq(func_ptr) || args.iter().any(eq),
        Instruction::AddressOf { src, .. } => *src == v,
        Instruction::Dereference { ptr, .. } => eq(ptr),
        Instruction::ExtractValue { tuple, .. } => eq(tuple),
        Instruction::Await { promise, .. } => eq(promise),
        Instruction::Yield { src, .. } => src.as_ref().is_some_and(eq),
    }
}

/// Program-level rule: when a substring-containment guard exists somewhere
/// in the program AND a static initializer builds an allowlist collection
/// (`new Set([...])` / `new Map(...)`) of URL-ish strings, the *definition*
/// itself is part of the vulnerability, attacker URLs embed allowed
/// entries. One finding per allowlist definition, spanned at the
/// definition.
pub(crate) fn check_allowlist_definitions(
    irs: &[&FunctionIR],
    facts: &FactTable,
) -> Vec<CheckerFinding> {
    // The definition finding inherits the guards' knowledge source: a
    // program whose substring guards all come from bundle-learned
    // containment callees (none built in) is a learned finding.
    let mut guard_spec = false;
    let mut guard_learned = false;
    for ir in irs {
        for guard in check(ir, facts) {
            match guard.provenance {
                Provenance::Spec | Provenance::Authored => guard_spec = true,
                Provenance::Learned => guard_learned = true,
            }
        }
    }
    if !guard_spec && !guard_learned {
        return Vec::new();
    }
    let guard_provenance = if guard_spec {
        Provenance::Spec
    } else {
        Provenance::Learned
    };
    let mut findings = Vec::new();
    for ir in irs {
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let (callee, args, dest) = match instr {
                    Instruction::CallStatic {
                        func, args, dest, ..
                    } => (func, args, dest),
                    _ => continue,
                };
                let seg = last_segment(callee);
                if !facts.is_collection_ctor(seg) {
                    continue;
                }
                // Entries may arrive as direct literal args (legacy union
                // lowering) or as stored elements of an allocated
                // collection: `[a, b]` lowers to `Allocate` + `StoreElement`s
                // bound through a copy (`const x = new Set([...])`).
                let mut stored: Vec<&Operand> = Vec::new();
                for a in args {
                    if let Operand::Var(v) = a
                        && let Some(alloc) = allocation_of(ir, *v)
                    {
                        for blk in ir.blocks.values() {
                            for ins in &blk.instructions {
                                if let Instruction::StoreField { base, src, .. }
                                | Instruction::StoreElement { base, src, .. } = ins
                                    && *base == alloc
                                {
                                    stored.push(src);
                                }
                            }
                        }
                    }
                }
                let mut urlish = false;
                let mut first_url_span = None;
                for a in args.iter().chain(stored.iter().copied()) {
                    if let Operand::StringLiteral(s) = a {
                        let l = s.to_ascii_lowercase();
                        if facts.url_literal_hints.iter().any(|h| l.contains(h)) {
                            urlish = true;
                            // The entry literal's own span: the concrete
                            // allowlist item an attacker embeds. Prefer it
                            // over the whole-definition span.
                            if first_url_span.is_none() {
                                first_url_span = Some(a);
                            }
                        }
                    }
                }
                if !urlish {
                    continue;
                }
                // Span of the first URL entry's *node*: the StringLiteral
                // operand doesn't carry a span, so fall back through the
                // dest (whole definition). Entry-level precision needs the
                // literal's byte range in Operand metadata, track TODO.
                let _ = first_url_span;
                let span = dest
                    .as_ref()
                    .and_then(|d| ir.var_metadata.get(d))
                    .and_then(|m| m.byte_range);
                findings.push(CheckerFinding {
                    provenance: guard_provenance,
                    function: ir.name.clone(),
                    rule: frensense_lang::rules::ALLOWLIST_DEFINITION_BYPASSABLE.to_string(),
                    message: String::new(),
                    params: Vec::new(),
                    span,
                    severity: String::new(),
                });
            }
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Verification-shape qualification for `credential_kdf_policy`
// ---------------------------------------------------------------------------
