// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Export of the whole-program graph into the `svfg/v1` envelope (#260).
//!
//! [`ProgramSvfg::to_program_artifact`] writes what the analysis already holds:
//! per-function nodes in canonical order, the local edges, the labelled
//! suppressed pass-through edges, the typed cross edges, the summaries and the
//! call-site resolution state. It changes no analysis result.

use super::*;
use crate::graph::program::{
    PROGRAM_MAGIC, PROGRAM_SCHEMA_VERSION, ProgramArtifact, ProgramCallSite, ProgramEdge,
    ProgramEdgeClass, ProgramFunction, ProgramNode, ProgramSummary,
};
use crate::graph::svfg::artifact::{
    IR_FINGERPRINT, SvfgArtifactError, encode_key, encode_kind, node_span,
};
use crate::graph::svfg::{ArgSlot, SvfgNode};

impl<'a> ProgramSvfg<'a> {
    /// Export the whole-program graph as a canonical [`ProgramArtifact`].
    ///
    /// `files` maps a function name to its source file; a missing entry yields
    /// an empty `file`. Functions are emitted sorted by name, nodes sorted by
    /// `(block, instr, var)`, edges sorted by `(from, to, class)`: the same
    /// order the analysis uses, so the bytes are stable across runs.
    ///
    /// `Suppressed` edges stay in the artifact, labelled, and
    /// [`ProgramArtifact::suppressed_edges_excluded`](crate::graph::program::ProgramArtifact::suppressed_edges_excluded) is set: skip them to walk
    /// the exact edge set of the backward taint engine.
    ///
    /// # Errors
    ///
    /// Returns a named [`SvfgArtifactError`] when a node index, function index
    /// or source span does not fit its fixed `u32` wire field.
    pub fn to_program_artifact(
        &self,
        files: &FxHashMap<String, String>,
    ) -> Result<ProgramArtifact, SvfgArtifactError> {
        let mut functions = Vec::with_capacity(self.functions.len());
        let mut nodes: Vec<ProgramNode> = Vec::new();
        let mut key_ids: FxHashMap<(usize, NodeKey), u32> =
            FxHashMap::with_capacity_and_hasher(0, Default::default());
        let mut sorted_keys: Vec<Vec<NodeKey>> = Vec::with_capacity(self.functions.len());

        for (fi, entry) in self.functions.iter().enumerate() {
            let start = u32::try_from(nodes.len()).map_err(|_| SvfgArtifactError::IdOverflow {
                field: "node_range.start",
            })?;
            let mut sorted: Vec<&SvfgNode> = entry.svfg.nodes().collect();
            sorted.sort_by_key(|n| (n.key.block.0, n.key.instr_idx, n.key.var.0));

            let mut keys = Vec::with_capacity(sorted.len());
            for node in &sorted {
                let id = u32::try_from(nodes.len())
                    .map_err(|_| SvfgArtifactError::IdOverflow { field: "id" })?;
                key_ids.insert((fi, node.key), id);
                keys.push(node.key);
                let key = encode_key(node.key)?;
                nodes.push(ProgramNode {
                    id,
                    function: u32::try_from(fi)
                        .map_err(|_| SvfgArtifactError::IdOverflow { field: "function" })?,
                    block: key.block,
                    instr: key.instr,
                    var: key.var,
                    kind: encode_kind(&node.kind)?,
                    span: node_span(entry.ir, &node.key)?,
                });
            }
            sorted_keys.push(keys);
            let end = u32::try_from(nodes.len()).map_err(|_| SvfgArtifactError::IdOverflow {
                field: "node_range.end",
            })?;
            functions.push(ProgramFunction {
                name: entry.name.clone(),
                file: files.get(&entry.name).cloned().unwrap_or_default(),
                signature_hash: signature_hash(entry.ir),
                node_range: (start, end),
                summary: entry.summary.as_ref().map(export_summary),
                call_sites: export_call_sites(entry)?,
            });
        }

        let mut edges = Vec::new();
        for (fi, keys) in sorted_keys.iter().enumerate() {
            let Some(entry) = self.functions.get(fi) else {
                continue;
            };
            for key in keys {
                let Some(&from) = key_ids.get(&(fi, *key)) else {
                    continue;
                };
                for succ in entry.svfg.successors(key) {
                    let &to = key_ids
                        .get(&(fi, succ))
                        .ok_or(SvfgArtifactError::InvalidEdgeEndpoint)?;
                    let class = if self.suppressed.contains(&(fi, *key, succ)) {
                        ProgramEdgeClass::Suppressed
                    } else {
                        entry
                            .svfg
                            .edge_class(key, &succ)
                            .map_or(ProgramEdgeClass::DefUse, ProgramEdgeClass::from)
                    };
                    edges.push(ProgramEdge { from, to, class });
                }
            }
        }

        // The final `sort_by_key` gives determinism; the map order does not
        // matter here.
        for (&(from_fn, from_key), targets) in &self.cross_edges {
            let Some(&from) = key_ids.get(&(from_fn, from_key)) else {
                continue;
            };
            for &(to_fn, to_key) in targets {
                let Some(&to) = key_ids.get(&(to_fn, to_key)) else {
                    continue;
                };
                let class = self.cross_edge_class(from_fn, from_key, to_fn, to_key);
                edges.push(ProgramEdge { from, to, class });
            }
        }

        edges.sort_by_key(|e| (e.from, e.to, e.class));
        edges.dedup_by_key(|e| (e.from, e.to, e.class));

        Ok(ProgramArtifact {
            magic: PROGRAM_MAGIC,
            schema_version: PROGRAM_SCHEMA_VERSION,
            ir_fingerprint: IR_FINGERPRINT,
            language: self
                .functions
                .first()
                .map_or_else(String::new, |f| f.ir.language.clone()),
            functions,
            nodes,
            edges,
            suppressed_edges_excluded: true,
        })
    }

    /// Classify one interprocedural edge by the node roles it joins.
    ///
    /// The receiver test comes first because a receiver edge ends at a formal
    /// parameter, like `ParamIn`.
    fn cross_edge_class(
        &self,
        from_fn: usize,
        from: NodeKey,
        to_fn: usize,
        to: NodeKey,
    ) -> ProgramEdgeClass {
        let Some(from_entry) = self.functions.get(from_fn) else {
            return ProgramEdgeClass::HeapCross;
        };
        let Some(to_entry) = self.functions.get(to_fn) else {
            return ProgramEdgeClass::HeapCross;
        };
        let from_kind = from_entry.svfg.node(&from).map(|n| &n.kind);
        let to_kind = to_entry.svfg.node(&to).map(|n| &n.kind);
        // Receiver passing also targets a formal parameter, so this test comes
        // before the `ParamIn` test.
        if let Some(NodeKind::ActualArg { arg_index, .. }) = from_kind
            && *arg_index == ArgSlot::Receiver
        {
            return ProgramEdgeClass::Receiver;
        }
        if let Some(NodeKind::FormalParam) = to_kind {
            return ProgramEdgeClass::ParamIn;
        }
        if let Some(NodeKind::FormalRet) = from_kind {
            return ProgramEdgeClass::ParamOut;
        }
        if self.is_closure_edge(from_fn, to_fn) {
            return ProgramEdgeClass::Closure;
        }
        ProgramEdgeClass::HeapCross
    }

    /// True when `to_fn` is lexically nested in `from_fn`: the rule the closure
    /// edge installer used, replayed on the same `enclosing_fn` chain.
    fn is_closure_edge(&self, from_fn: usize, to_fn: usize) -> bool {
        let (Some(from_entry), Some(to_entry)) =
            (self.functions.get(from_fn), self.functions.get(to_fn))
        else {
            return false;
        };
        let from_name = from_entry.name.as_str();
        let mut current = to_entry.ir.enclosing_fn.as_deref();
        for _ in 0..32 {
            let Some(name) = current else {
                return false;
            };
            if name == from_name {
                return true;
            }
            let Some(&enclosing) = self.func_index.get(name) else {
                return false;
            };
            let Some(entry) = self.functions.get(enclosing) else {
                return false;
            };
            current = entry.ir.enclosing_fn.as_deref();
        }
        false
    }
}

fn export_summary(summary: &TaintSummary) -> ProgramSummary {
    ProgramSummary {
        param_taints_return: summary.param_taints_return.clone(),
        partial: summary.partial,
    }
}

fn export_call_sites(entry: &FunctionEntry<'_>) -> Result<Vec<ProgramCallSite>, SvfgArtifactError> {
    let mut sites = Vec::with_capacity(entry.bindings.len());
    for binding in &entry.bindings {
        let mut callees = Vec::with_capacity(binding.callees.len());
        for &gi in &binding.callees {
            callees.push(
                u32::try_from(gi)
                    .map_err(|_| SvfgArtifactError::IdOverflow { field: "callees" })?,
            );
        }
        sites.push(ProgramCallSite {
            call_site: encode_key(binding.call_site)?,
            callee_name: binding.callee_name.clone(),
            resolved: !binding.callees.is_empty(),
            callees,
        });
    }
    Ok(sites)
}

/// FNV-1a 64 over language, name and parameter count: it changes exactly when a
/// caller's view of the signature does.
fn signature_hash(ir: &FunctionIR) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    // Field separator: a newline cannot appear in a function name or language.
    let fields = [
        "srgsig/1",
        ir.language.as_str(),
        ir.name.as_str(),
        &ir.parameters.len().to_string(),
    ];
    for field in fields {
        for &byte in field.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
        hash ^= u64::from(b'\n');
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}
