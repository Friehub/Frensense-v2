// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Read-only traversal of a built [`Svfg`]: nodes, counts and typed edges.
//!
//! The builder stays in the parent module; these methods only read the graph,
//! so a consumer that walks a graph never links the builder.

use super::{EdgeClass, NodeKey, Svfg, SvfgNode};

impl Svfg {
    /// Returns the node for the given key, if it exists.
    #[inline]
    pub fn node(&self, key: &NodeKey) -> Option<&SvfgNode> {
        self.nodes.get(key)
    }

    /// Iterates over every node in this function's SVFG (in arbitrary map order).
    pub fn nodes(&self) -> impl Iterator<Item = &SvfgNode> + '_ {
        self.nodes.values()
    }

    /// Number of nodes in this function's graph.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Directed value-flow edges leaving `key`. Returns an empty iterator if
    /// `key` is not in the graph.
    ///
    /// Note: a per-function `Svfg` includes conservative call-site pass-through
    /// edges; interprocedural consumers that want summary-suppressed edges
    /// should consult [`ProgramSvfg`](crate::analysis::forward::ProgramSvfg).
    pub fn successors(&self, key: &NodeKey) -> impl Iterator<Item = NodeKey> + '_ {
        self.nodes
            .get(key)
            .into_iter()
            .flat_map(|n| n.successors.iter().copied())
    }

    /// Directed value-flow edges entering `key`. Returns an empty iterator if
    /// `key` is not in the graph.
    ///
    /// Note: a per-function `Svfg` includes conservative call-site pass-through
    /// edges that [`ProgramSvfg`](crate::analysis::forward::ProgramSvfg) may
    /// suppress when every resolved callee has a complete summary.
    pub fn predecessors(&self, key: &NodeKey) -> impl Iterator<Item = NodeKey> + '_ {
        self.nodes
            .get(key)
            .into_iter()
            .flat_map(|n| n.predecessors.iter().copied())
    }

    /// Number of value-flow edges leaving every node in this function's graph.
    pub fn edge_count(&self) -> usize {
        self.nodes.values().map(|n| n.successors.len()).sum()
    }

    /// Semantic class of the directed edge `from -> to`, or `None` if the edge
    /// is not present in this graph.
    pub fn edge_class(&self, from: &NodeKey, to: &NodeKey) -> Option<EdgeClass> {
        self.edge_classes.get(&(*from, *to)).copied()
    }

}
