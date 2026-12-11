// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Canonical wire encoding for [`Svfg`].
//!
//! The runtime graph stores `FxHashMap` / `FxHashSet` adjacency sets and
//! `usize` indices. Serializing those directly emits every edge twice (once on
//! `successors`, once on `predecessors`) in non-deterministic hash order. This
//! module decouples the wire representation: nodes are emitted once in sorted
//! [`NodeKey`] order using fixed-width integers, and directed edges are emitted
//! once per `(from, to)` pair sorted by canonical node index.

use super::{ArgSlot, EdgeClass, NodeKey, NodeKind, Svfg, SvfgNode};
use crate::ir::function::{BlockId, VarId};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(super) struct WireNodeKey {
    pub(super) block: u64,
    pub(super) instr_idx: Option<u64>,
    pub(super) var: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum WireNodeKind {
    Phi,
    InstrDef,
    InstrUse,
    FormalParam,
    ActualArg {
        call_site: WireNodeKey,
        arg_index: u64,
    },
    ActualRet {
        call_site: WireNodeKey,
    },
    FormalRet,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct WireNode {
    pub(super) key: WireNodeKey,
    pub(super) kind: WireNodeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct WireSvfg {
    pub(super) nodes: Vec<WireNode>,
    pub(super) edges: Vec<(u32, u32, EdgeClass)>,
}

fn encode_usize(value: usize) -> u64 {
    value as u64
}

fn decode_usize<E: serde::de::Error>(value: u64) -> Result<usize, E> {
    usize::try_from(value).map_err(|_| E::custom("SVFG index exceeds usize::MAX"))
}

impl From<NodeKey> for WireNodeKey {
    fn from(key: NodeKey) -> Self {
        Self {
            block: encode_usize(key.block.0),
            instr_idx: key.instr_idx.map(encode_usize),
            var: encode_usize(key.var.0),
        }
    }
}

impl WireNodeKey {
    fn try_into_node_key<E: serde::de::Error>(self) -> Result<NodeKey, E> {
        Ok(NodeKey {
            block: BlockId(decode_usize(self.block)?),
            instr_idx: self.instr_idx.map(decode_usize).transpose()?,
            var: VarId(decode_usize(self.var)?),
        })
    }
}

impl From<&NodeKind> for WireNodeKind {
    fn from(kind: &NodeKind) -> Self {
        match kind {
            NodeKind::Phi => Self::Phi,
            NodeKind::InstrDef => Self::InstrDef,
            NodeKind::InstrUse => Self::InstrUse,
            NodeKind::FormalParam => Self::FormalParam,
            NodeKind::ActualArg {
                call_site,
                arg_index,
            } => Self::ActualArg {
                call_site: (*call_site).into(),
                arg_index: arg_index.wire_u64(),
            },
            NodeKind::ActualRet { call_site } => Self::ActualRet {
                call_site: (*call_site).into(),
            },
            NodeKind::FormalRet => Self::FormalRet,
        }
    }
}

impl WireNodeKind {
    fn try_into_node_kind<E: serde::de::Error>(self) -> Result<NodeKind, E> {
        Ok(match self {
            Self::Phi => NodeKind::Phi,
            Self::InstrDef => NodeKind::InstrDef,
            Self::InstrUse => NodeKind::InstrUse,
            Self::FormalParam => NodeKind::FormalParam,
            Self::ActualArg {
                call_site,
                arg_index,
            } => NodeKind::ActualArg {
                call_site: call_site.try_into_node_key()?,
                arg_index: ArgSlot::from_wire_u64(arg_index)
                    .ok_or_else(|| E::custom("arg slot does not fit u32"))?,
            },
            Self::ActualRet { call_site } => NodeKind::ActualRet {
                call_site: call_site.try_into_node_key()?,
            },
            Self::FormalRet => NodeKind::FormalRet,
        })
    }
}

impl WireSvfg {
    pub(super) fn try_from_svfg<E: serde::ser::Error>(svfg: &Svfg) -> Result<Self, E> {
        let mut sorted: Vec<&SvfgNode> = svfg.nodes.values().collect();
        sorted.sort_by_key(|n| (n.key.block.0, n.key.instr_idx, n.key.var.0));

        let mut key_to_idx: FxHashMap<NodeKey, u32> =
            FxHashMap::with_capacity_and_hasher(sorted.len(), Default::default());
        let mut nodes = Vec::with_capacity(sorted.len());

        for (idx, node) in sorted.iter().enumerate() {
            let wire_idx =
                u32::try_from(idx).map_err(|_| E::custom("SVFG node count exceeds u32::MAX"))?;
            key_to_idx.insert(node.key, wire_idx);
            nodes.push(WireNode {
                key: node.key.into(),
                kind: (&node.kind).into(),
            });
        }

        let mut edges = Vec::with_capacity(svfg.edge_count());
        for (from_idx, node) in sorted.iter().enumerate() {
            let from_u32 = from_idx as u32;
            for succ in node.successors() {
                let &to_u32 = key_to_idx
                    .get(&succ)
                    .ok_or_else(|| E::custom("SVFG edge references missing target node"))?;
                let class = svfg
                    .edge_class(&node.key, &succ)
                    .unwrap_or(EdgeClass::DefUse);
                edges.push((from_u32, to_u32, class));
            }
        }
        edges.sort_unstable();

        Ok(Self { nodes, edges })
    }

    pub(super) fn try_into_svfg<E: serde::de::Error>(self) -> Result<Svfg, E> {
        let mut keys = Vec::with_capacity(self.nodes.len());
        let mut nodes: FxHashMap<NodeKey, SvfgNode> =
            FxHashMap::with_capacity_and_hasher(self.nodes.len(), Default::default());

        for wire_node in self.nodes {
            let key = wire_node.key.try_into_node_key()?;
            let kind = wire_node.kind.try_into_node_kind()?;
            if nodes.contains_key(&key) {
                return Err(E::custom("duplicate SVFG node key in serialized graph"));
            }
            keys.push(key);
            nodes.insert(
                key,
                SvfgNode {
                    key,
                    kind,
                    successors: FxHashSet::default(),
                    predecessors: FxHashSet::default(),
                },
            );
        }

        let mut graph = Svfg {
            nodes,
            edge_classes: FxHashMap::default(),
        };
        for (from_idx, to_idx, class) in self.edges {
            let from_key = *keys
                .get(from_idx as usize)
                .ok_or_else(|| E::custom("SVFG edge source index out of range"))?;
            let to_key = *keys
                .get(to_idx as usize)
                .ok_or_else(|| E::custom("SVFG edge target index out of range"))?;
            graph.add_typed_edge(from_key, to_key, class);
        }

        Ok(graph)
    }
}

impl serde::Serialize for Svfg {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireSvfg::try_from_svfg(self)?.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Svfg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        WireSvfg::deserialize(deserializer)?.try_into_svfg()
    }
}
