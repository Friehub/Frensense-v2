// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::ir::function::{FunctionIR, Instruction, Operand, VarId};

use super::super::noise::looks_taint_relevant;
use super::helpers::{call_and_dest, operand_vars, package_for_call, value_dest};
use super::{Candidate, Family};

pub(super) fn propose(
    family: &Family,
    builtin: &FactTable,
    positive_alerts: bool,
    positive_irs: &[FunctionIR],
) -> (Vec<Candidate>, Vec<String>) {
    let mut candidates = Vec::new();
    let mut notes = Vec::new();
    if positive_alerts || positive_irs.is_empty() {
        return (candidates, notes);
    }

    let mut producers: rustc_hash::FxHashMap<VarId, String> = Default::default();
    for ir in positive_irs {
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                if let Some((callee, Some(dest))) = call_and_dest(ir, instr) {
                    producers.insert(dest, callee);
                }
            }
        }
        // Keep the original call identity as value-preserving IR operations
        // carry its result through to a known sink's argument.
        for _ in 0..8 {
            let mut grew = false;
            for block in ir.blocks.values() {
                for instr in &block.instructions {
                    let Some(dest) = value_dest(instr) else {
                        continue;
                    };
                    if producers.contains_key(&dest) {
                        continue;
                    }
                    if let Some(name) = operand_vars(instr)
                        .into_iter()
                        .find_map(|var| producers.get(&var).cloned())
                    {
                        producers.insert(dest, name);
                        grew = true;
                    }
                }
            }
            if !grew {
                break;
            }
        }
    }

    let mut seen: std::collections::BTreeSet<String> = Default::default();
    for ir in positive_irs {
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let (callee, _) = match call_and_dest(ir, instr) {
                    Some(pair) => pair,
                    None => continue,
                };
                let segment = callee.rsplit('.').next().unwrap_or(&callee);
                if builtin.sink_signature(segment).is_none() {
                    continue;
                }
                let args = match instr {
                    Instruction::CallStatic { args, .. }
                    | Instruction::CallVirtual { args, .. } => args,
                    _ => continue,
                };
                for arg in args {
                    let Operand::Var(var) = arg else {
                        continue;
                    };
                    let Some(producer) = producers.get(var) else {
                        continue;
                    };
                    let producer_segment = producer.rsplit('.').next().unwrap_or(producer);
                    if builtin.sink_signature(producer_segment).is_some()
                        || builtin.sanitizer_fact(producer_segment).is_some()
                        || !looks_taint_relevant(producer_segment)
                        || !seen.insert(producer.clone())
                    {
                        continue;
                    }
                    notes.push(format!(
                        "source candidate: `{producer}` (produces an argument `{callee}` \
                         already treats as a sink, and the positive is silent)"
                    ));
                    candidates.push(Candidate::Source {
                        pattern: producer.clone(),
                        package: package_for_call(family, producer, false),
                    });
                }
            }
        }
    }
    (candidates, notes)
}
