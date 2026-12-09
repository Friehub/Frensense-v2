// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `mod.rs` to keep that module readable.

use super::*;

/// Run the object-level authorization check over one function.
pub(crate) fn check(ir: &FunctionIR, facts: &FactTable) -> Vec<CheckerFinding> {
    if facts.idor_finder_sinks.is_empty() {
        return Vec::new();
    }
    let index = FnIndex::build(ir);
    let doms = dominators(ir);
    let mut out = Vec::new();
    for (bid, block) in &ir.blocks {
        for (idx, ins) in block.instructions.iter().enumerate() {
            let (call, operands, arguments) = match ins {
                Instruction::CallStatic {
                    func,
                    args,
                    arg_names,
                    ..
                } => {
                    let arguments: Vec<_> = args
                        .iter()
                        .enumerate()
                        .map(|(i, a)| (a.clone(), arg_names.get(i).map(String::as_str)))
                        .collect();
                    (last_segment(func), arguments.clone(), arguments)
                }
                Instruction::CallVirtual {
                    method,
                    receiver,
                    args,
                    arg_names,
                    ..
                } => {
                    let arguments: Vec<_> = args
                        .iter()
                        .enumerate()
                        .map(|(i, a)| (a.clone(), arg_names.get(i).map(String::as_str)))
                        .collect();
                    let mut ops = vec![(receiver.clone(), None)];
                    ops.extend(arguments.iter().cloned());
                    (last_segment(method), ops, arguments)
                }
                _ => continue,
            };
            if !facts.idor_finder_sinks.contains(call) {
                continue;
            }
            // The records this call produces: its result, plus every
            // argument object it writes through (`db.First(&u, id)` fills
            // `u` and returns a handle). Query payloads and request-derived
            // values are inputs, not records.
            let mut loaded: FxHashSet<VarId> = FxHashSet::default();
            if let Some(d) = ins.dest() {
                loaded.insert(d);
            }
            for (op, _) in &operands {
                if let Operand::Var(v) = op
                    && !index.param_derived(*v)
                    && !index.is_payload_object(*v, facts)
                {
                    loaded.insert(index.pointee_of(*v).unwrap_or(*v));
                }
            }
            if loaded.is_empty() {
                continue;
            }
            // Only explicit arguments are lookup keys. The receiver is the
            // table, collection or query handle the finder runs on - treating
            // it as the key made a slice accessor (`handlers.Last()`) and an
            // iterator search (`protocols.into_iter().find(..)`) read as
            // request-keyed object loads.
            let Some(key) = request_key(&index, facts, &arguments) else {
                continue;
            };
            let finding = match prove(&index, facts, &operands, &loaded, (*bid, idx), &doms) {
                Proof::None => Some((
                    UNPROVEN,
                    format!(
                        "`{call}` loads a record keyed by request data (`{key}`) with no \
                         ownership proof: scope the query to the caller or check the \
                         record's owner before using it."
                    ),
                )),
                Proof::AgainstRequest(field) => Some((
                    CONTRADICTED,
                    format!(
                        "`{call}` checks `{field}` against another request value: the caller \
                         controls both sides, so the check does not bind the record to the \
                         authenticated principal."
                    ),
                )),
                Proof::Proven => None,
            };
            if let Some((rule, message)) = finding {
                out.push(CheckerFinding {
                    function: ir.name.clone(),
                    rule: rule.to_string(),
                    message,
                    params: Vec::new(),
                    span: ir.instr_span(ins),
                    severity: "medium".to_string(),
                    provenance: Provenance::Spec,
                });
            }
        }
    }
    out
}
