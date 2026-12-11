// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

// ---------------------------------------------------------------------------
// Guard map (task 8.3, minimal form)
// ---------------------------------------------------------------------------

/// One registered guard: the block it makes safe, the classes it was proven
/// for (empty = a structural guard valid for every class) and, when a
/// sanitizer fact registered it, that fact's call name.
#[derive(Clone, Debug)]
pub(super) struct GuardEntry {
    pub(super) block: BlockId,
    pub(super) classes: Vec<String>,
    pub(super) call: Option<String>,
}

impl GuardEntry {
    /// A guard with no sanitizer fact behind it (direct truthiness or a
    /// comparison): valid for every class, nothing to name when audited.
    fn structural(block: BlockId) -> Self {
        Self {
            block,
            classes: Vec::new(),
            call: None,
        }
    }
}

/// The sanitizer fact behind a guard that cut a walk, for `--show-suppressed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GuardFact {
    pub call: String,
    pub classes: Vec<String>,
}

/// Per-function guard analysis: which variables are *checked* by a
/// guard-style call (`.test(x)`, `includes(x)`, allowlist `has(x)`) in which
/// blocks, plus dominator sets.
///
/// A value-flow graph alone cannot see guards: `if (SAFE.test(x)) sink(x)`
/// has the guard on a *sibling* use of `x`, so a backward walk from the sink
/// never passes through it. The fix is structural: the branch condition is
/// derived from a guard call on `x`; if that branch dominates the block the
/// sink lives in, any `x` value flowing there was checked.
#[derive(Debug, Default)]
pub(super) struct GuardMap {
    /// var → blocks whose terminator branch is derived from a guard-style
    /// call on that var, together with the classes that guard was proven for
    /// (empty = an unqualified structural guard, valid for every class).
    guards: FxHashMap<VarId, Vec<GuardEntry>>,
    /// block → set of blocks that dominate it (reflexive), computed once.
    dominators: FxHashMap<BlockId, FxHashSet<BlockId>>,
}

impl GuardMap {
    /// `file_package_imports`: the owning file's package-import table (or
    /// the single-file fallback table), used to arm package-scoped
    /// guard-style sanitizer facts through their import origin, a
    /// scoped guard only registers when the callee's origin names its
    /// package; unknown origin leaves it inert (recall-safe: an
    /// unproven guard must never validate a value).
    pub(super) fn build(
        ir: &FunctionIR,
        facts: &FactTable,
        config: &TaintConfig,
        file_package_imports: Option<&FxHashMap<String, crate::graph::module::PackageImport>>,
    ) -> Self {
        let mut guards: FxHashMap<VarId, Vec<GuardEntry>> = FxHashMap::default();

        // Walk: cond var → def instruction, up to 3 hops, collecting
        // guard-call vars along the way (handles `!ALLOWED.has(x)`,
        // `x != null && SAFE.test(x)` shape fragments).
        // Find guard calls and the vars they check.
        // A guard call is a CallVirtual/CallStatic whose method has a
        // guard-style SanitizerFact. The checked var is each Var arg
        // (predicate on an argument) and the receiver (predicate on the
        // receiver, e.g. `file.includes('..')`) - the fact's default
        // "all arguments" reading.
        //
        // A fact that declares `sanitizes_args` narrows that: only those
        // argument slots are validated, and the receiver is not (the set
        // names arguments, so a declared guard never silently validates a
        // receiver it was not proven for).
        let checked_vars = |instr: &Instruction| -> (Vec<VarId>, Vec<String>, String) {
            let (method, receiver, args, origin) = match instr {
                Instruction::CallVirtual {
                    method,
                    receiver,
                    args,
                    ..
                } => {
                    // Receiver import alias: `ALLOWLIST.has(x)` where
                    // ALLOWLIST was imported from a package.
                    let origin = match receiver {
                        Operand::Var(r) => FactTable::receiver_root(ir, *r)
                            .and_then(|root| file_package_imports.and_then(|m| m.get(&root)))
                            .map(|p| p.package.clone()),
                        _ => None,
                    };
                    (method, Some(receiver), args, origin)
                }
                Instruction::CallStatic { func, args, .. } => {
                    // Static import: `import { isSafe } from 'pkg'`.
                    let origin = file_package_imports
                        .and_then(|m| m.get(func))
                        .map(|p| p.package.clone());
                    (func, None, args, origin)
                }
                _ => return (Vec::new(), Vec::new(), String::new()),
            };
            let Some(f) = facts.sanitizer_fact_scoped(method, origin.as_deref()) else {
                return (Vec::new(), Vec::new(), String::new());
            };
            if !f.guard_style {
                return (Vec::new(), Vec::new(), String::new());
            }
            let classes = facts.sanitizer_classes(method, origin.as_deref());
            // The call is guard-style; also confirm the method really is one
            // of the configured/known guards (fact table already ensures
            // this). Collect checked vars.
            let mut out = Vec::new();
            if f.sanitizes_args.is_empty()
                && let Some(Operand::Var(r)) = receiver
            {
                out.push(*r);
            }
            for (slot, a) in args.iter().enumerate() {
                if !f.sanitizes_args.is_empty() && !f.sanitizes_args.contains(&slot) {
                    continue;
                }
                if let Operand::Var(v) = a {
                    out.push(*v);
                    let mut cur_v = *v;
                    for _ in 0..3 {
                        if let Some(def) = ir.def_instruction(cur_v) {
                            match def {
                                Instruction::AddressOf { src, .. } => {
                                    out.push(*src);
                                    cur_v = *src;
                                }
                                Instruction::Assign {
                                    src: Operand::Var(s),
                                    ..
                                } => {
                                    out.push(*s);
                                    cur_v = *s;
                                }
                                _ => break,
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
            (out, classes, method.clone())
        };

        let exits = |bid: BlockId| -> bool {
            let mut cur = bid;
            for _ in 0..5 {
                match ir.blocks.get(&cur).map(|b| &b.terminator) {
                    Some(Terminator::Return { .. } | Terminator::Throw { .. }) => return true,
                    Some(Terminator::Jump(next)) => cur = *next,
                    _ => return false,
                }
            }
            false
        };

        let mut block_ids: Vec<BlockId> = ir.blocks.keys().copied().collect();
        block_ids.sort_by_key(|b| b.0);
        for &bid in &block_ids {
            let Some(blk) = ir.blocks.get(&bid) else {
                continue;
            };
            let (cond_var, true_block, false_block) = match &blk.terminator {
                Terminator::Branch {
                    cond: Operand::Var(c),
                    true_block,
                    false_block,
                } => (Some(*c), *true_block, *false_block),
                _ => continue,
            };
            let Some(cond_var) = cond_var else { continue };
            // Direct truthiness rejection: exactly one arm of this branch
            // exits (`if (!t) { ...; return; }` / `if (t) { return; } ...`).
            // A variable referenced directly in the condition - the
            // condition var itself, or one reached through a `!` chain
            // only - has been validated by the author's rejection test on
            // the surviving arm: whatever reaches the dominated blocks
            // passed the check (falsy/typeof-narrowed values are exactly
            // what these guards reject). Without this, early-return
            // validation on the value itself is invisible to the walk -
            // only recognized sanitizer/predicate CALLS cut - which is
            // the mre05 truthy/type-guard false-positive class.
            let true_exits = exits(true_block);
            let false_exits = false_block != true_block && exits(false_block);
            let direct_safe = if true_exits && !false_exits {
                Some(false_block)
            } else if false_exits && !true_exits {
                Some(true_block)
            } else {
                None
            };
            if let Some(safe) = direct_safe {
                guards
                    .entry(cond_var)
                    .or_default()
                    .push(GuardEntry::structural(safe));
            }
            // Hop 0..3 up the def chain from the condition, tracking polarity/sense.
            let mut frontier = vec![(cond_var, true)];
            for _hop in 0..3 {
                let mut next = Vec::new();
                for (v, sense) in &frontier {
                    let Some(instr) = ir.def_instruction(*v) else {
                        continue;
                    };
                    match instr {
                        Instruction::CallStatic { .. } | Instruction::CallVirtual { .. } => {
                            let (vars, classes, guard_call) = checked_vars(instr);
                            for cv in vars {
                                let true_exits = exits(true_block);
                                let false_exits = exits(false_block);
                                let safe_block = if true_exits && !false_exits {
                                    false_block
                                } else if (false_exits && !true_exits) || *sense {
                                    true_block
                                } else {
                                    false_block
                                };
                                guards.entry(cv).or_default().push(GuardEntry {
                                    block: safe_block,
                                    classes: classes.clone(),
                                    call: Some(guard_call.clone()),
                                });
                            }
                        }
                        Instruction::UnaryOp {
                            op,
                            src: Operand::Var(u),
                            ..
                        } => {
                            let new_sense = if op == "!" || op == "neg" || op == "not" {
                                !*sense
                            } else {
                                *sense
                            };
                            // `!`-chain member: part of the direct rejection
                            // test, validated on the surviving arm.
                            if let Some(safe) = direct_safe {
                                guards
                                    .entry(*u)
                                    .or_default()
                                    .push(GuardEntry::structural(safe));
                            }
                            next.push((*u, new_sense));
                        }
                        Instruction::BinaryOp { op, lhs, rhs, .. } => {
                            let literal_sibling = matches!(
                                (lhs, rhs),
                                (Operand::StringLiteral(_), _)
                                    | (_, Operand::StringLiteral(_))
                                    | (Operand::IntLiteral(_), _)
                                    | (_, Operand::IntLiteral(_))
                            );
                            let is_comparison = op.contains("in")
                                || op == "=="
                                || op == "==="
                                || op == "!="
                                || op == "!=="
                                || op == "not";
                            if literal_sibling && is_comparison {
                                let is_inverted = op == "!=" || op == "!==" || op == "not in";
                                let is_denylist = match (lhs, rhs) {
                                    (Operand::StringLiteral(s), _)
                                        if facts.is_guard_denylist(s) =>
                                    {
                                        true
                                    }
                                    (_, Operand::StringLiteral(s))
                                        if facts.is_guard_denylist(s) =>
                                    {
                                        true
                                    }
                                    _ => false,
                                };
                                let effective_sense = if is_inverted ^ is_denylist {
                                    !*sense
                                } else {
                                    *sense
                                };
                                let safe_block = if effective_sense {
                                    true_block
                                } else {
                                    false_block
                                };
                                for op in [lhs, rhs] {
                                    if let Operand::Var(u) = op {
                                        guards
                                            .entry(*u)
                                            .or_default()
                                            .push(GuardEntry::structural(safe_block));
                                        if let Some(Instruction::UnaryOp {
                                            op: uop,
                                            src: Operand::Var(inner),
                                            ..
                                        }) = ir.def_instruction(*u)
                                            && uop == "typeof"
                                        {
                                            guards
                                                .entry(*inner)
                                                .or_default()
                                                .push(GuardEntry::structural(safe_block));
                                        }
                                    }
                                }
                            }
                            for op in [lhs, rhs] {
                                if let Operand::Var(u) = op {
                                    next.push((*u, *sense));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if next.is_empty() {
                    break;
                }
                frontier = next;
            }
        }
        let _ = config;

        super::guard_paths::copy_member_paths(ir, &mut guards);

        // Dominators: shared structural module (also serves policy guard
        // dominance and control-dependence queries in checks).
        let dominators = crate::ir::control::dominators(ir);


        Self { guards, dominators }
    }

    /// The guard that dominates `sink_block` and was proven for this sink's
    /// class, as `(call, classes)` when a sanitizer fact registered it.
    ///
    /// The outer `Option` is "is guarded"; the inner one is "which fact":
    /// a direct-truthiness or comparison guard has no fact behind it, so
    /// there is nothing to name in `--show-suppressed`.
    pub(super) fn guard_hit(
        &self,
        var: VarId,
        sink_block: BlockId,
        sink_class: Option<&str>,
    ) -> Option<Option<GuardFact>> {
        let gs = self.guards.get(&var)?;
        let doms = self.dominators.get(&sink_block)?;
        gs.iter()
            .find(|e| {
                doms.contains(&e.block)
                    && (e.classes.is_empty()
                        || e.classes.iter().any(|c| c == "*")
                        || sink_class.is_some_and(|class| e.classes.iter().any(|c| c == class)))
            })
            .map(|e| {
                e.call.clone().map(|call| GuardFact {
                    call,
                    classes: e.classes.clone(),
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::taint::config::TaintConfig;
    use crate::analysis::taint::engine::{BackwardVerdict, SinkFinding};
    use crate::analysis::taint::facts::{FactTable, SanitizerFact, seeded_tables};
    use crate::scan::{prepare, scan_prepared};

    /// The tainted value arrives in argument 0; the guard checks argument 1.
    const GUARD_CHECKS_OTHER_SLOT: &str = r#"
export async function bad(req: any, res: any) {
  const name = req.body.name
  if (check(name, 'literal')) {
    exec(name)
  }
}
"#;

    /// The tainted value arrives in argument 1; the guard checks it there.
    const GUARD_CHECKS_TAINTED_SLOT: &str = r#"
export async function bad(req: any, res: any) {
  const name = req.body.name
  if (check('literal', name)) {
    exec(name)
  }
}
"#;

    /// Production tables plus a guard-style `check` fact whose validated
    /// slots are exactly `slots` (the shape a fact declares, installed on
    /// the published map an embedder writes).
    fn tables(slots: &[usize]) -> (TaintConfig, FactTable) {
        let (config, mut facts) = seeded_tables(["ts"]);
        facts.sanitizer_facts.insert(
            "check".to_string(),
            SanitizerFact {
                call: "check".to_string(),
                package: None,
                kind: "allowlist".to_string(),
                sanitizes_args: slots.iter().copied().collect(),
                guard_style: true,
            },
        );
        (config, facts)
    }

    fn exec_finding(src: &str, slots: &[usize]) -> SinkFinding {
        let files = vec![("test.ts".to_string(), src.to_string(), "ts".to_string())];
        let (config, facts) = tables(slots);
        let prepared = prepare(&files).expect("prepare");
        scan_prepared(&prepared, &config, &facts)
            .findings
            .into_iter()
            .find(|f| f.sink == "exec")
            .expect("exec sink must be reached")
    }

    /// The legacy empty set keeps the documented default: every argument the
    /// guard call receives is validated, wherever the taint arrived.
    #[test]
    fn a_guard_without_a_slot_set_validates_every_argument() {
        for src in [GUARD_CHECKS_OTHER_SLOT, GUARD_CHECKS_TAINTED_SLOT] {
            let f = exec_finding(src, &[]);
            assert_eq!(
                f.verdict,
                BackwardVerdict::Sanitized,
                "an empty `sanitizes_args` means all arguments; got {f:?}"
            );
        }
    }

    /// A declared set is authoritative: the guard validates only the listed
    /// slots, so a value arriving in an unlisted one stays live and reaches
    /// the sink (the recall-safe direction - a narrower fact must never
    /// silence a finding it was not proven for).
    #[test]
    fn a_guard_with_a_slot_set_validates_only_those_arguments() {
        let listed = exec_finding(GUARD_CHECKS_TAINTED_SLOT, &[1]);
        assert_eq!(
            listed.verdict,
            BackwardVerdict::Sanitized,
            "the tainted value arrives in the declared slot; got {listed:?}"
        );

        let unlisted = exec_finding(GUARD_CHECKS_OTHER_SLOT, &[1]);
        assert_eq!(
            unlisted.verdict,
            BackwardVerdict::Vulnerable,
            "the tainted value arrives in a slot the fact does not declare; got {unlisted:?}"
        );
        assert!(
            unlisted.alert.is_some(),
            "an unvalidated argument must still alert; got {unlisted:?}"
        );

        // The set is honoured by membership, not merely by being non-empty:
        // declaring slot 0 flips both fixtures.
        assert_eq!(
            exec_finding(GUARD_CHECKS_OTHER_SLOT, &[0]).verdict,
            BackwardVerdict::Sanitized
        );
        assert_eq!(
            exec_finding(GUARD_CHECKS_TAINTED_SLOT, &[0]).verdict,
            BackwardVerdict::Vulnerable
        );
    }
}
