// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Versioned per-function SVFG wire artifact (`svfg/v1`, #259).
//!
//! Decouples the external, content-addressable graph representation from
//! runtime `Svfg` hash sets and pointer-sized indices. Every record uses fixed
//! integer widths, canonical `(block, instr, var)` / `(from, to, class)` sort
//! order, and an explicit header (`SVFG_MAGIC`, `SVFG_SCHEMA_VERSION`,
//! `IR_FINGERPRINT`) so incompatible builds fail with a named error.

use super::{ArgSlot, EdgeClass, NodeKey, NodeKind, Svfg, SvfgNode};
use crate::ir::function::{BlockId, FunctionIR, VarId};
use rustc_hash::{FxHashMap, FxHashSet};
use std::fmt::{self, Write as _};

/// Magic header identifying a binary `svfg/v1` artifact.
pub const SVFG_MAGIC: [u8; 6] = *b"FSVFG\0";

/// Current wire schema version for per-function SVFG exports.
pub const SVFG_SCHEMA_VERSION: u16 = 1;

/// Oldest `svfg` schema version this engine build decodes.
pub const MIN_SUPPORTED_SVFG_VERSION: u16 = 1;

/// Committed FNV-1a 64 fingerprint over the SVFG node/edge and IR schema tags.
///
/// Any change to `ir_fingerprint_canonical()` fails `ir_fingerprint_is_committed`
/// until this constant is updated and `SVFG_SCHEMA_VERSION` is reviewed.
pub const IR_FINGERPRINT: u64 = 0x7b63_84dc_d567_cff3;

/// Width of the wire band that holds the reserved keys. Room for
/// [`super::key_role::PARAM_SLOTS`] parameter slots plus the two keys above them.
const SENTINEL_BAND: usize = 1024;

const _: () = assert!(
    super::key_role::PARAM_SLOTS + 2 <= SENTINEL_BAND,
    "the parameter band must fit inside SENTINEL_BAND"
);
const U32_NORMAL_LIMIT: usize = (u32::MAX as usize) - SENTINEL_BAND;

/// Canonical description hashed by [`ir_fingerprint`].
#[must_use]
pub(crate) fn ir_fingerprint_canonical() -> String {
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "frensense-svfg/1");
    let _ = writeln!(
        out,
        "node_kinds:Phi,InstrDef,InstrUse,FormalParam,ActualArg,ActualRet,FormalRet"
    );
    let _ = writeln!(
        out,
        "edge_classes:DefUse,IntraInstr,Mem,Heap,BufferBuiltin,ParamIn,ParamOut,Receiver,Suppressed"
    );
    let _ = writeln!(
        out,
        "ir_instrs:Assign,Cast,UnaryOp,BinaryOp,LoadField,StoreField,LoadElement,StoreElement,LoadGlobal,StoreGlobal,CallStatic,CallVirtual,CallPointer,Allocate,AddressOf,Dereference,ExtractValue,Await,Yield"
    );
    let _ = writeln!(out, "ir_terms:None,Jump,Branch,Return,Throw");
    out
}

/// FNV-1a 64 over the canonical SVFG/IR schema description.
#[must_use]
pub fn ir_fingerprint() -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for &byte in ir_fingerprint_canonical().as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// Named error returned when encoding or decoding an [`SvfgArtifact`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SvfgArtifactError {
    /// Input does not begin with [`SVFG_MAGIC`].
    InvalidMagic,
    /// Schema version is outside `[MIN_SUPPORTED_SVFG_VERSION, SVFG_SCHEMA_VERSION]`.
    UnsupportedSchemaVersion {
        /// Version encoded in the artifact header.
        found: u16,
        /// Minimum version supported by this decoder.
        min_supported: u16,
        /// Maximum version supported by this decoder.
        max_supported: u16,
    },
    /// Artifact was produced under a different [`IR_FINGERPRINT`].
    FingerprintMismatch {
        /// Fingerprint encoded in the artifact header.
        found: u64,
        /// Fingerprint of this engine build.
        expected: u64,
    },
    /// Input buffer ended before the declared payload finished.
    TruncatedPayload,
    /// A string field contained invalid UTF-8 bytes.
    InvalidUtf8,
    /// An enum tag byte was outside the known variant set.
    InvalidTag {
        /// Name of the field whose tag failed validation.
        kind: &'static str,
        /// Raw tag byte read from the buffer.
        tag: u8,
    },
    /// A runtime index exceeded the fixed `u32` wire range.
    IdOverflow {
        /// Name of the overflowing field.
        field: &'static str,
    },
    /// Two nodes in the artifact share the same `(block, instr, var)` coordinate.
    DuplicateNode,
    /// An edge references a node index not present in `nodes`.
    InvalidEdgeEndpoint,
    /// A record references a function index not present in `functions`.
    InvalidFunctionIndex,
    /// A function's `node_range` is not a contiguous prefix boundary of `nodes`.
    InvalidNodeRange,
}

impl fmt::Display for SvfgArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid SVFG artifact magic header"),
            Self::UnsupportedSchemaVersion {
                found,
                min_supported,
                max_supported,
            } => write!(
                f,
                "unsupported SVFG schema version {found} (supported: {min_supported}..={max_supported})"
            ),
            Self::FingerprintMismatch { found, expected } => write!(
                f,
                "SVFG IR fingerprint mismatch: artifact has 0x{found:016x}, engine expects 0x{expected:016x}"
            ),
            Self::TruncatedPayload => f.write_str("truncated SVFG artifact payload"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in SVFG artifact string"),
            Self::InvalidTag { kind, tag } => {
                write!(f, "invalid SVFG artifact {kind} tag {tag}")
            }
            Self::IdOverflow { field } => {
                write!(f, "SVFG artifact {field} exceeds u32 range")
            }
            Self::DuplicateNode => f.write_str("duplicate node key in SVFG artifact"),
            Self::InvalidEdgeEndpoint => f.write_str("SVFG artifact edge references missing node"),
            Self::InvalidFunctionIndex => {
                f.write_str("SVFG artifact record references missing function")
            }
            Self::InvalidNodeRange => f.write_str("SVFG artifact function node range is invalid"),
        }
    }
}

impl std::error::Error for SvfgArtifactError {}

/// Node coordinate in a [`SvfgArtifact`] (fixed-width `u32` IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
pub struct SvfgArtifactKey {
    /// Block identifier.
    pub block: u32,
    /// Instruction index within the block (`None` for phi nodes).
    pub instr: Option<u32>,
    /// Variable identifier.
    pub var: u32,
}

/// Tagged node role in a [`SvfgArtifact`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
pub enum SvfgArtifactNodeKind {
    /// SSA phi merge node.
    Phi,
    /// Instruction definition site.
    InstrDef,
    /// Instruction operand use site.
    InstrUse,
    /// Function formal parameter.
    FormalParam,
    /// Call-site actual argument (`arg_index == u32::MAX` for receiver).
    ActualArg {
        /// Call instruction key.
        call_site: SvfgArtifactKey,
        /// Positional argument slot, or `u32::MAX` for receiver.
        arg_index: u32,
    },
    /// Call-site destination variable.
    ActualRet {
        /// Call instruction key.
        call_site: SvfgArtifactKey,
    },
    /// Value returned by a `Return` terminator.
    FormalRet,
}

/// One node record in a [`SvfgArtifact`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
pub struct SvfgArtifactNode {
    /// Canonical node index (`0..nodes.len()`) referenced by edges.
    pub id: u32,
    /// Block identifier.
    pub block: u32,
    /// Instruction index (`None` for phi nodes).
    pub instr: Option<u32>,
    /// Variable identifier.
    pub var: u32,
    /// Role played by this node.
    pub kind: SvfgArtifactNodeKind,
    /// Source byte range `(start, end)` if available from IR metadata.
    pub span: Option<(u32, u32)>,
}

/// One directed, typed edge record in a [`SvfgArtifact`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
pub struct SvfgArtifactEdge {
    /// Canonical source node ID.
    pub from: u32,
    /// Canonical target node ID.
    pub to: u32,
    /// Semantic edge classification.
    pub class: EdgeClass,
}

/// Versioned, canonical per-function SVFG wire artifact (`svfg/v1`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
pub struct SvfgArtifact {
    /// Magic bytes (`"FSVFG\0"`).
    pub magic: [u8; 6],
    /// Schema format version (`1` for `svfg/v1`).
    pub schema_version: u16,
    /// Compatibility fingerprint of the lowering / IR / SVFG schema.
    pub ir_fingerprint: u64,
    /// Source language identifier (for example `"python"` or `"ts"`).
    pub language: String,
    /// Source file path associated with the function.
    pub file: String,
    /// Function name from the lowered IR.
    pub function: String,
    /// Nodes sorted by `(block, instr, var)`.
    pub nodes: Vec<SvfgArtifactNode>,
    /// Directed edges sorted by `(from, to, class)`.
    pub edges: Vec<SvfgArtifactEdge>,
}

fn encode_u32_id(val: usize, field: &'static str) -> Result<u32, SvfgArtifactError> {
    if val >= usize::MAX - SENTINEL_BAND {
        let offset = (usize::MAX - val) as u32;
        return Ok(u32::MAX - offset);
    }
    if val <= U32_NORMAL_LIMIT {
        return Ok(val as u32);
    }
    Err(SvfgArtifactError::IdOverflow { field })
}

/// `encode_u32_id` maps the reserved keys of [`super::KeyRole`] onto values in
/// this band, so a key near `usize::MAX` keeps its identity on the wire.
fn decode_u32_id(val: u32) -> usize {
    if val >= u32::MAX - (SENTINEL_BAND as u32) {
        let offset = (u32::MAX - val) as usize;
        return usize::MAX - offset;
    }
    val as usize
}

pub(crate) fn encode_key(key: NodeKey) -> Result<SvfgArtifactKey, SvfgArtifactError> {
    Ok(SvfgArtifactKey {
        block: encode_u32_id(key.block.0, "block")?,
        instr: key
            .instr_idx
            .map(|i| encode_u32_id(i, "instr"))
            .transpose()?,
        var: encode_u32_id(key.var.0, "var")?,
    })
}

pub(crate) fn decode_key(key: SvfgArtifactKey) -> NodeKey {
    NodeKey {
        block: BlockId(decode_u32_id(key.block)),
        instr_idx: key.instr.map(decode_u32_id),
        var: VarId(decode_u32_id(key.var)),
    }
}

pub(crate) fn encode_kind(kind: &NodeKind) -> Result<SvfgArtifactNodeKind, SvfgArtifactError> {
    Ok(match kind {
        NodeKind::Phi => SvfgArtifactNodeKind::Phi,
        NodeKind::InstrDef => SvfgArtifactNodeKind::InstrDef,
        NodeKind::InstrUse => SvfgArtifactNodeKind::InstrUse,
        NodeKind::FormalParam => SvfgArtifactNodeKind::FormalParam,
        NodeKind::ActualArg {
            call_site,
            arg_index,
        } => SvfgArtifactNodeKind::ActualArg {
            call_site: encode_key(*call_site)?,
            arg_index: arg_index.wire_u32(),
        },
        NodeKind::ActualRet { call_site } => SvfgArtifactNodeKind::ActualRet {
            call_site: encode_key(*call_site)?,
        },
        NodeKind::FormalRet => SvfgArtifactNodeKind::FormalRet,
    })
}

fn decode_kind(kind: &SvfgArtifactNodeKind) -> NodeKind {
    match kind {
        SvfgArtifactNodeKind::Phi => NodeKind::Phi,
        SvfgArtifactNodeKind::InstrDef => NodeKind::InstrDef,
        SvfgArtifactNodeKind::InstrUse => NodeKind::InstrUse,
        SvfgArtifactNodeKind::FormalParam => NodeKind::FormalParam,
        SvfgArtifactNodeKind::ActualArg {
            call_site,
            arg_index,
        } => NodeKind::ActualArg {
            call_site: decode_key(*call_site),
            arg_index: ArgSlot::from_wire_u32(*arg_index),
        },
        SvfgArtifactNodeKind::ActualRet { call_site } => NodeKind::ActualRet {
            call_site: decode_key(*call_site),
        },
        SvfgArtifactNodeKind::FormalRet => NodeKind::FormalRet,
    }
}

pub(crate) fn node_span(
    ir: &FunctionIR,
    key: &NodeKey,
) -> Result<Option<(u32, u32)>, SvfgArtifactError> {
    let raw = key
        .instruction(ir)
        .and_then(|instr| ir.instr_span(instr))
        .or_else(|| ir.var_span(key.var));
    match raw {
        Some((start, end)) => {
            let s = u32::try_from(start).map_err(|_| SvfgArtifactError::IdOverflow {
                field: "span.start",
            })?;
            let e = u32::try_from(end)
                .map_err(|_| SvfgArtifactError::IdOverflow { field: "span.end" })?;
            Ok(Some((s, e)))
        }
        None => Ok(None),
    }
}

impl Svfg {
    /// Export this per-function SVFG into a canonical, versioned [`SvfgArtifact`] (`svfg/v1`).
    ///
    /// # Errors
    ///
    /// Returns [`SvfgArtifactError::IdOverflow`] when an index or source span
    /// does not fit its fixed `u32` wire field, and
    /// [`SvfgArtifactError::InvalidEdgeEndpoint`] when an edge names a node the
    /// graph does not hold.
    pub fn to_artifact(
        &self,
        ir: &FunctionIR,
        file: &str,
    ) -> Result<SvfgArtifact, SvfgArtifactError> {
        let mut sorted: Vec<&SvfgNode> = self.nodes.values().collect();
        sorted.sort_by_key(|n| (n.key.block.0, n.key.instr_idx, n.key.var.0));

        let mut key_to_id: FxHashMap<NodeKey, u32> =
            FxHashMap::with_capacity_and_hasher(sorted.len(), Default::default());
        let mut nodes = Vec::with_capacity(sorted.len());

        for (idx, node) in sorted.iter().enumerate() {
            let id =
                u32::try_from(idx).map_err(|_| SvfgArtifactError::IdOverflow { field: "id" })?;
            key_to_id.insert(node.key, id);
            let k = encode_key(node.key)?;
            nodes.push(SvfgArtifactNode {
                id,
                block: k.block,
                instr: k.instr,
                var: k.var,
                kind: encode_kind(&node.kind)?,
                span: node_span(ir, &node.key)?,
            });
        }

        let mut edges = Vec::with_capacity(self.edge_count());
        for (from_idx, node) in sorted.iter().enumerate() {
            let from = from_idx as u32;
            for succ in node.successors() {
                let &to = key_to_id
                    .get(&succ)
                    .ok_or(SvfgArtifactError::InvalidEdgeEndpoint)?;
                let class = self
                    .edge_classes
                    .get(&(node.key, succ))
                    .copied()
                    .unwrap_or(EdgeClass::DefUse);
                edges.push(SvfgArtifactEdge { from, to, class });
            }
        }
        edges.sort_by_key(|e| (e.from, e.to, e.class));

        Ok(SvfgArtifact {
            magic: SVFG_MAGIC,
            schema_version: SVFG_SCHEMA_VERSION,
            ir_fingerprint: IR_FINGERPRINT,
            language: ir.language.clone(),
            file: file.to_string(),
            function: ir.name.clone(),
            nodes,
            edges,
        })
    }
}

impl SvfgArtifact {
    /// Reconstruct a runtime [`Svfg`] from this validated artifact.
    ///
    /// # Errors
    ///
    /// Returns [`SvfgArtifactError::DuplicateNode`] for a repeated node id or
    /// coordinate, and [`SvfgArtifactError::InvalidEdgeEndpoint`] for an edge
    /// whose endpoints are not in `nodes`.
    pub fn to_svfg(&self) -> Result<Svfg, SvfgArtifactError> {
        let mut id_to_key: FxHashMap<u32, NodeKey> =
            FxHashMap::with_capacity_and_hasher(self.nodes.len(), Default::default());
        let mut nodes: FxHashMap<NodeKey, SvfgNode> =
            FxHashMap::with_capacity_and_hasher(self.nodes.len(), Default::default());

        for n in &self.nodes {
            let key = decode_key(SvfgArtifactKey {
                block: n.block,
                instr: n.instr,
                var: n.var,
            });
            if nodes.contains_key(&key) || id_to_key.insert(n.id, key).is_some() {
                return Err(SvfgArtifactError::DuplicateNode);
            }
            nodes.insert(
                key,
                SvfgNode {
                    key,
                    kind: decode_kind(&n.kind),
                    successors: FxHashSet::default(),
                    predecessors: FxHashSet::default(),
                },
            );
        }

        let mut graph = Svfg {
            nodes,
            edge_classes: FxHashMap::default(),
        };
        for e in &self.edges {
            let from = *id_to_key
                .get(&e.from)
                .ok_or(SvfgArtifactError::InvalidEdgeEndpoint)?;
            let to = *id_to_key
                .get(&e.to)
                .ok_or(SvfgArtifactError::InvalidEdgeEndpoint)?;
            graph.add_typed_edge(from, to, e.class);
        }
        Ok(graph)
    }
}
