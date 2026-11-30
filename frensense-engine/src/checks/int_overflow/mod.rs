// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Integer overflow in allocation-size arithmetic (CWE-190 -> CWE-680):
//! `malloc(count * elem_size)` where the multiplication can wrap past the
//! platform's allocation-size limit yields an undersized buffer that the
//! subsequent fill overruns. Modeled on the 2026 CVE class (llama.cpp
//! CVE-2026-27940, Perl CVE-2026-8376, glibc CVE-2026-0861).
//!
//! Built-in = how to look; learned = what to conclude: the prover below is
//! the stable, language-agnostic "how" (provable ranges, wrap threshold,
//! allocation-capacity provenance). Which rule fires - id, threshold, and
//! advisory - comes from `FactTable::integer_overflow_rules`: seeded by
//! the default pack and extended by a corpus bundle from a family's
//! `[frensense] check-rule:` declaration
//! (`LearnedFactEntry::IntegerOverflowRule`). New rules of this class come
//! from the pack or a corpus bundle; the engine does not change.
//!
//! Zero-FP by construction:
//! - Both operand intervals must be provable and non-negative at the
//!   multiplication's block (guards narrow via branch sharpening;
//!   unknown operands skip the site).
//! - The product corner (computed in `i128`, never wrapped) must exceed
//!   the rule's wrap threshold (u64::MAX == SIZE_MAX on LP64/LLP64).
//! - The product must flow into an allocation's capacity argument, whose
//!   index comes from the lang-declared capacity spec. `calloc`-style
//!   `ParamProduct` allocators multiply internally and are excluded, as
//!   are deallocations (no capacity spec).

use rustc_hash::FxHashSet;

use crate::analysis::taint::facts::FactTable;
#[cfg(test)]
mod tests;

use crate::analysis::value::{self, ValueInfo};
use crate::checks::CheckerFinding;
use crate::checks::Provenance;
use crate::checks::last_segment;
use crate::checks::memory_summary::{CapacitySpec, MemorySummaryRegistry};
use crate::ir::function::{BlockId, FunctionIR, Instruction, Operand, VarId};

/// Conservative inclusive upper bound for an unboundedly dynamic size
/// operand under the unbounded-operand modality: the largest size the
/// value lattice can denote. Two such operands can only exceed ANY
/// realistic allocation-size threshold at their worst-case corner.
const DYNAMIC_MAX: i64 = i64::MAX;

/// Conservative inclusive upper-bound test for an unboundedly dynamic size
/// operand under the unbounded-operand modality: a var the value lattice
/// cannot bound at all (no interval, no provable constant) anywhere in the
/// function - by definition `malloc(rows * cols)` operator-provided data.
fn operand_is_dynamic(op: &Operand, val_info: &ValueInfo) -> bool {
    match op {
        Operand::Var(v) => {
            val_info.range(*v).is_none()
                && val_info.range_at(BlockId(0), *v).is_none()
                && val_info.const_int(*v).is_none()
        }
        _ => false,
    }
}

/// Evaluate an operand's inclusive integer interval at a block entry,
/// mirroring the spatial checker's range lookup (block-entry sharpened
/// state first, then the merged per-definition value).
fn range_of(op: &Operand, block: BlockId, val_info: &ValueInfo) -> Option<(i64, i64)> {
    match op {
        Operand::IntLiteral(k) => Some((*k, *k)),
        Operand::Var(v) => {
            if let Some(r) = val_info.range_at(block, *v) {
                return Some(r);
            }
            if let Some(c) = val_info.const_int_at(block, *v) {
                return Some((c, c));
            }
            if let Some(r) = val_info.range(*v) {
                return Some(r);
            }
            val_info.const_int(*v).map(|c| (c, c))
        }
        _ => None,
    }
}

/// Argument index carrying a single caller-computed capacity for `func`,
/// when the callee allocates fresh memory whose size is that argument.
/// Capacity shapes come from the lang-declared vocabulary: `Param(i)` is
/// the caller-computed size; `ParamProduct` multiplies internally
/// (calloc-style, overflow-checked there); `Exact`/`Unknown` have no
/// caller size expression. Non-allocators (no fresh return) yield `None`.
fn alloc_capacity_arg(func: &str, summaries: &MemorySummaryRegistry) -> Option<usize> {
    match summaries.return_capacity(func)? {
        CapacitySpec::Param(i) => Some(*i),
        CapacitySpec::ParamProduct(..) | CapacitySpec::Exact(_) | CapacitySpec::Unknown => None,
    }
}

/// Forward closure of `start` through value-preserving copies
/// (`Assign`/`Cast`), then check whether any copy reaches an allocation
/// call's capacity argument. Returns the allocator's name when it does.
fn flows_into_alloc_capacity(
    ir: &FunctionIR,
    start: VarId,
    summaries: &MemorySummaryRegistry,
) -> Option<String> {
    let mut set: FxHashSet<VarId> = FxHashSet::default();
    set.insert(start);
    loop {
        let mut grew = false;
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let flow = match instr {
                    Instruction::Assign {
                        dest,
                        src: Operand::Var(v),
                    }
                    | Instruction::Cast {
                        dest,
                        src: Operand::Var(v),
                        ..
                    } => Some((*dest, *v)),
                    _ => None,
                };
                if let Some((dest, v)) = flow {
                    grew |= set.contains(&v) && set.insert(dest);
                }
            }
        }
        if !grew {
            break;
        }
    }
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            if let Instruction::CallStatic { func, args, .. } = instr
                && let Some(idx) = alloc_capacity_arg(func, summaries)
                && let Some(Operand::Var(v)) = args.get(idx)
                && set.contains(v)
            {
                return Some(last_segment(func).to_string());
            }
        }
    }
    None
}

fn operand_label(ir: &FunctionIR, op: &Operand) -> String {
    match op {
        Operand::Var(v) => ir.var_name(*v),
        Operand::IntLiteral(k) => k.to_string(),
        other => format!("{:?}", other),
    }
}

/// Run the allocation-size integer overflow check over one function for
/// every active rule in the spec-seeded, bundle-extended rule table
/// (`FactTable::integer_overflow_rules`), deduplicated by id + threshold.
pub(crate) fn check(
    ir: &FunctionIR,
    summaries: &MemorySummaryRegistry,
    facts: &FactTable,
) -> Vec<CheckerFinding> {
    let val_info = value::analyze(ir);
    let mut out = Vec::new();
    let mut seen: FxHashSet<(String, u128)> = FxHashSet::default();
    for (rule, provenance) in &facts.integer_overflow_rules {
        if !seen.insert((rule.rule_id.clone(), rule.wrap_threshold)) {
            continue;
        }
        check_rule(ir, &val_info, summaries, rule, *provenance, &mut out);
    }
    out
}

/// The prover for one rule: find wrap-capable size multiplications whose
/// product flows into an allocation capacity argument.
fn check_rule(
    ir: &FunctionIR,
    val_info: &ValueInfo,
    summaries: &MemorySummaryRegistry,
    rule: &crate::analysis::taint::facts::IntegerOverflowRule,
    provenance: Provenance,
    out: &mut Vec<CheckerFinding>,
) {
    let threshold = i128::try_from(rule.wrap_threshold).unwrap_or(i128::MAX);
    for (bid, block) in &ir.blocks {
        for instr in &block.instructions {
            let Instruction::BinaryOp { dest, op, lhs, rhs } = instr else {
                continue;
            };
            if op != "*" {
                continue;
            }
            let lhs_range = range_of(lhs, *bid, val_info);
            let rhs_range = range_of(rhs, *bid, val_info);
            // Default contract: both operand intervals must be PROVABLE
            // and non-negative; an unprovable operand skips the site
            // (zero-FP by construction). The corpus-taught unbounded
            // modality additionally accepts the plain
            // `malloc(rows * cols)` shape: BOTH operands unboundedly
            // dynamic (no provable interval on either side and no
            // constant), modeled at the platform worst case. Mixed shapes
            // (`strlen(s) * 2`, one proven bounded side) and provably
            // dynamic operands stay under the default contract.
            let (al, ah, bl, bh, lhs_unb, rhs_unb) = match (lhs_range, rhs_range) {
                (Some(l), Some(r)) => (l.0, l.1, r.0, r.1, false, false),
                (None, None)
                    if rule.unbounded_product
                        && operand_is_dynamic(lhs, val_info)
                        && operand_is_dynamic(rhs, val_info) =>
                {
                    (0, DYNAMIC_MAX, 0, DYNAMIC_MAX, true, true)
                }
                _ => continue,
            };
            // Only non-negative sizes participate (signed/unknown ranges skip).
            if al < 0 || bl < 0 {
                continue;
            }
            let corners = [
                i128::from(al) * i128::from(bl),
                i128::from(al) * i128::from(bh),
                i128::from(ah) * i128::from(bl),
                i128::from(ah) * i128::from(bh),
            ];
            let max_corner = corners.iter().max().copied().unwrap_or(0);
            if max_corner <= threshold {
                continue;
            }
            let Some(allocator) = flows_into_alloc_capacity(ir, *dest, summaries) else {
                continue;
            };
            out.push(CheckerFinding {
                provenance,
                function: ir.name.clone(),
                rule: rule.rule_id.clone(),
                severity: rule.severity.clone(),
                message: String::new(),
                params: vec![
                    ("message", rule.message.clone()),
                    ("lhs", operand_label(ir, lhs)),
                    (
                        "al",
                        if lhs_unb {
                            "unbounded".to_string()
                        } else {
                            al.to_string()
                        },
                    ),
                    (
                        "ah",
                        if lhs_unb {
                            "unbounded".to_string()
                        } else {
                            ah.to_string()
                        },
                    ),
                    ("rhs", operand_label(ir, rhs)),
                    (
                        "bl",
                        if rhs_unb {
                            "unbounded".to_string()
                        } else {
                            bl.to_string()
                        },
                    ),
                    (
                        "bh",
                        if rhs_unb {
                            "unbounded".to_string()
                        } else {
                            bh.to_string()
                        },
                    ),
                    ("threshold", rule.wrap_threshold.to_string()),
                    ("allocator", allocator),
                ],
                span: ir.var_span(*dest).or_else(|| match lhs {
                    Operand::Var(v) => ir.var_span(*v),
                    _ => None,
                }),
            });
        }
    }
}

#[cfg(test)]
/// Assertions lifted from the doc examples of items that are now
/// crate-private; a doctest cannot see them.
mod doc_examples {
    #[test]
    fn doc_example_check() {
        use crate::analysis::taint::facts::{FactTable, IntegerOverflowRule};
        use crate::checks::Provenance;
        use crate::checks::int_overflow::check;
        use crate::checks::memory_summary::{CapacitySpec, MemorySummary, MemorySummaryRegistry};
        use crate::harness::lower_source;

        // `malloc` takes its size from argument 0.
        let mut summaries = MemorySummaryRegistry::default();
        summaries.summaries.insert(
            "malloc".into(),
            MemorySummary {
                returns_fresh: true,
                return_capacity: CapacitySpec::Param(0),
                consumes_params: vec![],
                out_params_fresh: vec![],
            },
        );
        // A deliberately small threshold keeps the arithmetic obvious.
        let mut facts = FactTable::default();
        facts.integer_overflow_rules.push((
            IntegerOverflowRule {
                rule_id: "int_overflow".into(),
                wrap_threshold: 1000,
                severity: "high".into(),
                message: String::new(),
                unbounded_product: false,
            },
            Provenance::Spec,
        ));
        let rules = |src: &str| -> Vec<String> {
            let fns = lower_source("t.c", src, "c").unwrap();
            check(&fns["f"], &summaries, &facts)
                .into_iter()
                .map(|f| f.rule)
                .collect()
        };

        // 100 * 100 = 10000 exceeds the threshold and feeds an allocation size.
        assert_eq!(
            rules("void f(void) { int a = 100; int b = 100; char *p = malloc(a * b); }"),
            ["int_overflow"]
        );
        // 10 * 10 = 100 does not.
        assert!(
            rules("void f(void) { int a = 10; int b = 10; char *p = malloc(a * b); }").is_empty()
        );
        // Operands that are not provable ranges skip the site.
        assert!(rules("void f(int a, int b) { char *p = malloc(a * b); }").is_empty());
    }
}
