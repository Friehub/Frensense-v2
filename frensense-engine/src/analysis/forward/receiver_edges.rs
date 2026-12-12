// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! One object, two methods: `qb.setCommand(x).build()` writes `this.cmd` in
//! the first callee and reads it in the second.
//!
//! Both calls sit at different sites and use different lowering temporaries,
//! so the sibling rule never pairs them. The receiver chain does: a callee
//! that returns its receiver makes the call result stand for that object.

use super::edges::sort_dedup_edges;
use super::heap_model::{
    CrossEdge, ObjectRoot, canonical_var, collect_field_ops, fields_match, object_roots,
};
use super::*;

impl ProgramSvfg<'_> {
    /// Join a callee's `this.field` store to another callee's `this.field`
    /// load when both callees were called on the same object.
    pub(super) fn install_receiver_cross_edges(&mut self) {
        let mut new_edges: Vec<CrossEdge> = Vec::new();

        for fi in 0..self.functions.len() {
            let Some(entry) = self.functions.get(fi) else {
                continue;
            };
            let bindings = entry.bindings.clone();
            if bindings.len() < 2 {
                continue;
            }
            let alias = entry.receiver_alias.clone();
            let canon = |v: VarId| canonical_var(entry.ir, &alias, v);

            for (i, bi) in bindings.iter().enumerate() {
                let Some(ri) = bi.receiver else { continue };
                for bj in bindings.iter().skip(i + 1) {
                    let Some(rj) = bj.receiver else { continue };
                    if canon(ri.var) != canon(rj.var) {
                        continue;
                    }
                    for (&first, &second) in bi.callees.iter().zip(bj.callees.iter()) {
                        if first == second {
                            continue;
                        }
                        for (writer, reader) in [(first, second), (second, first)] {
                            let (Some(w_ir), Some(r_ir)) = (
                                self.functions.get(writer).map(|e| e.ir),
                                self.functions.get(reader).map(|e| e.ir),
                            ) else {
                                continue;
                            };
                            receiver_field_flow(w_ir, r_ir, writer, reader, &mut new_edges);
                        }
                    }
                }
            }
        }

        for ((writer, wk), (reader, rk)) in new_edges {
            self.cross_edges
                .entry((writer, wk))
                .or_default()
                .push((reader, rk));
        }
        for edges in self.cross_edges.values_mut() {
            sort_dedup_edges(edges);
        }
    }
}

/// Every store on `writer`'s receiver that a matching load on `reader`'s
/// receiver can reach.
fn receiver_field_flow(
    writer_ir: &FunctionIR,
    reader_ir: &FunctionIR,
    writer: usize,
    reader: usize,
    out: &mut Vec<CrossEdge>,
) {
    let writer_roots = object_roots(writer_ir);
    let reader_roots = object_roots(reader_ir);
    let (stores, _) = collect_field_ops(writer_ir);
    let (_, loads) = collect_field_ops(reader_ir);
    for store in stores {
        if writer_roots.get(&store.base).copied() != Some(ObjectRoot::Param(0)) {
            continue;
        }
        for load in &loads {
            if reader_roots.get(&load.base).copied() != Some(ObjectRoot::Param(0)) {
                continue;
            }
            if !fields_match(store.field.as_str(), load.field.as_str()) {
                continue;
            }
            out.push(((writer, store.src_use), (reader, load.dest)));
        }
    }
}
