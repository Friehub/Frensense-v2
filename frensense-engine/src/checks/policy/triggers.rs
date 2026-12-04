// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Which call sites a policy's trigger selects, and where a guard sits.
use crate::analysis::taint::facts::PolicyScope;
use crate::ir::control::DomSets;
use crate::ir::function::{BlockId, FunctionIR, Instruction, Operand};
use rustc_hash::FxHashMap;

/// A taught callable matches a written callee in one of two modes:
///
/// - bare fact (`issue_refund`): matched by the callee's last segment, the
///   dominant learned-check rule that every sink vocabulary shares;
/// - qualified fact (`payments.issue_refund`, `storage::ops::wipe_volume`):
///   matched through the full dotted tail against the callee's written
///   path, so a trigger pinned to one member no longer collides with an
///   unrelated object that happens to share the verb
///   (`billing.issue_refund` stays silent for a `payments.issue_refund`
///   policy).
///
/// Presence-level requirements only see bare segment lists (see
/// `call_segments`), so they keep bare matching; this narrowing applies
/// exactly where instruction-letter callee paths are available.
#[inline]
pub(super) fn callee_matches(taught: &str, written: &str) -> bool {
    if !taught.contains('.') && !taught.contains("::") {
        let seg = crate::checks::last_segment(written);
        // A decorated mirror of the taught operation: a `extractAllTo`
        // trigger also governs `extractAllToAsync`, the same call in its
        // promise form.
        return seg == taught
            || crate::analysis::taint::facts::mirror_call_base(seg) == Some(taught);
    }
    let norm = |s: &str| -> String { s.replace("::", ".") };
    let t = norm(taught);
    let w = norm(written);
    if w == t {
        return true;
    }
    let mut dotted_tail = String::with_capacity(t.len() + 1);
    dotted_tail.push('.');
    dotted_tail.push_str(&t);
    w.ends_with(dotted_tail.as_str())
}

/// Require a package-qualified policy trigger to originate from that package.
///
/// This is a conservative precision gate: calls only match when the file's
/// import table proves that the written local name belongs to the taught
/// package. A matching namespace spelling alone is not package identity.
pub(super) fn package_origin_matches(
    written: &str,
    package: &str,
    imports: Option<&FxHashMap<String, crate::graph::module::PackageImport>>,
) -> bool {
    let Some(imports) = imports else {
        return false;
    };
    let written = written.replace("::", ".");
    imports.iter().any(|(local, import)| {
        import.package == package
            && (written == *local
                || written
                    .strip_prefix(local.as_str())
                    .is_some_and(|rest| rest.starts_with('.')))
    })
}

/// True when the file imports `package` at all, whatever local name it binds.
///
/// A member call's receiver is not modelled: framework objects reach the
/// function as parameters or locals (`response.set_cookie(..)`, `res.jwt(..)`),
/// so no import can be shown to name them. The only evidence a policy has that
/// the call belongs to its framework is that the framework is in scope.
pub(super) fn package_in_scope(
    package: &str,
    imports: Option<&FxHashMap<String, crate::graph::module::PackageImport>>,
) -> bool {
    imports.is_some_and(|imports| imports.values().any(|import| import.package == package))
}

fn import_symbol_matches_package(
    symbol: &str,
    package: &str,
    imports: Option<&FxHashMap<String, crate::graph::module::PackageImport>>,
) -> bool {
    imports.is_some_and(|imports| {
        imports
            .values()
            .any(|import| import.package == package && import.symbol.as_deref() == Some(symbol))
    })
}

/// Every call instruction in `ir` whose callee's last segment is `seg`,
/// as (bid, instr index, written callee, args, keyword names, span) tuples.
/// The index orders same-block guard/trigger pairs; the written callee is
/// the path as the source spelled it (`response.set_cookie`), which the
/// finding reports so a reader knows which call fired; `keyword names` is
/// parallel to `args` and may be shorter (missing entry = positional).
pub(super) type TriggerSite<'a> = (
    BlockId,
    usize,
    String,
    &'a [Operand],
    &'a [String],
    Option<(usize, usize)>,
);

pub(super) fn trigger_sites<'a>(
    ir: &'a FunctionIR,
    seg: &str,
    aliases: Option<&FxHashMap<String, String>>,
    package: Option<&str>,
    imports: Option<&FxHashMap<String, crate::graph::module::PackageImport>>,
) -> Vec<TriggerSite<'a>> {
    let mut out = Vec::new();
    for (&bid, block) in &ir.blocks {
        for (idx, instr) in block.instructions.iter().enumerate() {
            // Written callee path: static calls carry their full path
            // (Rust `storage::ops::wipe_volume`); member calls are
            // reconstructed from the receiver chain (`payments.x` ->
            // `payments.x`), so qualified facts can match the exact
            // member instead of every object sharing the bare verb.
            let name = match instr {
                Instruction::CallStatic { func, .. } => func.clone(),
                Instruction::CallVirtual {
                    method, receiver, ..
                } => crate::analysis::forward::receiver_call_path(ir, receiver, method),
                _ => continue,
            };
            // The callee's bare last segment, or an import alias resolving
            // to `seg` (`refund` -> `issue_refund`), counts as the trigger.
            // A qualified taught name matches the written callee path
            // instead of the bare verb (see `callee_matches`).
            let matches = callee_matches(seg, &name)
                || aliases.is_some_and(|m| {
                    m.get(crate::checks::last_segment(&name))
                        .is_some_and(|sym| callee_matches(seg, sym))
                });
            if !matches {
                continue;
            }
            if let Some(package) = package {
                // Two ways a call site can belong to the policy's package:
                //
                // - the written callee resolves through the import table
                //   (`flask.set_cookie`, an aliased `secureCookie`);
                // - the callee is a MEMBER call and the package is in scope.
                //   The receiver is not modelled (a framework object arrives
                //   as a parameter), so requiring an import to name it dropped
                //   every `response.set_cookie(..)` policy - a false negative
                //   on exactly the code the rule exists to report. A free call
                //   is NOT excused this way: an app-local `def set_cookie` in
                //   a file that imports the framework must stay silent.
                let resolves_to_package = package_origin_matches(&name, package, imports)
                    || aliases.is_some_and(|m| {
                        m.iter().any(|(local, sym)| {
                            crate::checks::last_segment(&name) == local
                                && import_symbol_matches_package(sym, package, imports)
                        })
                    });
                // Being a member call is not enough on its own: when the
                // trigger's own name is what the package exports
                // (`import { decode } from 'jsonwebtoken'`), an unrelated
                // `utils.decode(..)` is a look-alike, not the framework API.
                // The exemption is for the framework-object shape only
                // (`response.set_cookie(..)` where `import flask` binds no
                // `set_cookie`).
                let trigger_is_imported_symbol = import_symbol_matches_package(
                    crate::checks::last_segment(&name),
                    package,
                    imports,
                );
                let member_call = matches!(instr, Instruction::CallVirtual { .. })
                    && !trigger_is_imported_symbol
                    && package_in_scope(package, imports);
                if !resolves_to_package && !member_call {
                    continue;
                }
            }
            let (args, arg_names) = call_args(instr).unwrap_or((&[], &[]));
            out.push((bid, idx, name, args, arg_names, ir.instr_span(instr)));
        }
    }
    out
}

/// A call instruction's argument list and its parallel keyword names, for
/// site indexing outside the match arm that already destructures it. The
/// name slice may be shorter than the argument slice; a missing entry is a
/// positional argument.
pub(super) fn call_args(instr: &Instruction) -> Option<(&[Operand], &[String])> {
    match instr {
        Instruction::CallStatic {
            args, arg_names, ..
        } => Some((args.as_slice(), arg_names.as_slice())),
        Instruction::CallVirtual {
            args, arg_names, ..
        } => Some((args.as_slice(), arg_names.as_slice())),
        _ => None,
    }
}

/// The segment set a requirement is evaluated against.
pub(super) fn scope_segs<'a>(
    scope: PolicyScope,
    fn_segs: &'a [String],
    module_segs: &'a [String],
) -> &'a [String] {
    match scope {
        PolicyScope::Function => fn_segs,
        PolicyScope::Module => module_segs,
    }
}

/// True when some call to `seg` provably executes before the trigger:
/// its block dominates the trigger's block, or both share a block with the
/// guard at a lower instruction index. Falls back to mere presence when no
/// dominance information was computed (caller contract: function-scoped
/// guard/require requirements always pass one).
pub(super) fn guard_executes_before(
    ir: &FunctionIR,
    seg: &str,
    trigger_block: BlockId,
    trigger_idx: usize,
    doms: Option<&DomSets>,
) -> bool {
    let mut sites: Vec<(BlockId, usize)> = Vec::new();
    for (&bid, block) in &ir.blocks {
        for (idx, instr) in block.instructions.iter().enumerate() {
            let matched = match instr {
                Instruction::CallStatic { func, .. } => callee_matches(seg, func),
                Instruction::CallVirtual {
                    method, receiver, ..
                } => {
                    let path = crate::analysis::forward::receiver_call_path(ir, receiver, method);
                    callee_matches(seg, &path)
                }
                _ => false,
            };
            if matched {
                sites.push((bid, idx));
            }
        }
    }
    if sites.is_empty() {
        return false;
    }
    let Some(doms) = doms else {
        return true;
    };
    sites.iter().any(|&(gb, gi)| {
        if gb == trigger_block {
            gi < trigger_idx
        } else {
            doms.get(&trigger_block).is_some_and(|d| d.contains(&gb))
        }
    })
}
