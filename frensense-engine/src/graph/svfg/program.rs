// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Whole-program graph artifact (`svfg/v1` envelope, #260).
//!
//! This is the interprocedural companion to [`SvfgArtifact`](crate::graph::svfg::artifact::SvfgArtifact).
//! It keeps the `svfg/v1` header (`schema_version`, `IR_FINGERPRINT`) and adds
//! one flat record set: `functions[]`, then `nodes[]` with a function index,
//! then `edges[]` with a typed class. A consumer can rebuild the exact edge set
//! the backward walk traverses, including the suppressed-edge decision, without
//! re-running the engine.
//!
//! ## Edge classes
//!
//! Local (intra-function) edges keep their [`EdgeClass`](crate::graph::svfg::EdgeClass)
//! meaning. Cross-function edges add:
//!
//! * `ParamIn` - call argument to formal parameter.
//! * `ParamOut` - formal return to call destination.
//! * `Receiver` - method receiver to receiver parameter.
//! * `HeapCross` - field store to field load across a call boundary.
//! * `Closure` - captured free variable to its defining scope.
//! * `Suppressed` - a local pass-through edge the summary replaced. It stays in
//!   the artifact, labelled, because [`ProgramArtifact::suppressed_edges_excluded`](crate::graph::program::ProgramArtifact::suppressed_edges_excluded)
//!   says the walker skips it.

use crate::graph::svfg::EdgeClass;
use crate::graph::svfg::artifact::{SVFG_SCHEMA_VERSION, SvfgArtifactKey, SvfgArtifactNodeKind};

/// Magic header identifying a whole-program `svfg/v1` artifact.
pub const PROGRAM_MAGIC: [u8; 6] = *b"FPGMG\0";

/// Wire schema version of the program artifact (same scheme as `svfg/v1`).
pub const PROGRAM_SCHEMA_VERSION: u16 = SVFG_SCHEMA_VERSION;

/// Semantic class of a directed edge in a [`ProgramArtifact`].
///
/// Variant order is the wire tag order; do not reorder.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProgramEdgeClass {
    /// SSA definition-to-use edge within one function.
    DefUse,
    /// Intra-instruction operand-to-definition edge.
    IntraInstr,
    /// Memory-state pass-through edge.
    Mem,
    /// Field-sensitive heap edge within one function.
    Heap,
    /// C buffer-manipulation builtin mutation edge.
    BufferBuiltin,
    /// Interprocedural call argument edge (`ActualArg -> FormalParam`).
    ParamIn,
    /// Interprocedural return edge (`FormalRet -> ActualRet`).
    ParamOut,
    /// Interprocedural method receiver edge.
    Receiver,
    /// Field store to field load across a call boundary.
    HeapCross,
    /// Captured free variable to its defining scope.
    Closure,
    /// Local pass-through edge replaced by a complete callee summary.
    Suppressed,
}

impl From<EdgeClass> for ProgramEdgeClass {
    fn from(class: EdgeClass) -> Self {
        match class {
            EdgeClass::DefUse => Self::DefUse,
            EdgeClass::IntraInstr => Self::IntraInstr,
            EdgeClass::Mem => Self::Mem,
            EdgeClass::Heap => Self::Heap,
            EdgeClass::BufferBuiltin => Self::BufferBuiltin,
            EdgeClass::ParamIn => Self::ParamIn,
            EdgeClass::ParamOut => Self::ParamOut,
            EdgeClass::Receiver => Self::Receiver,
            EdgeClass::Suppressed => Self::Suppressed,
        }
    }
}

/// Relational taint summary of one function, as exported.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProgramSummary {
    /// Indexed by formal parameter slot: `true` when taint at that slot can
    /// reach one of the function's return values.
    pub param_taints_return: Vec<bool>,
    /// `true` when the function sits in a call-graph cycle, so the summary is
    /// a fixpoint and may never remove a conservative edge.
    pub partial: bool,
}

/// Resolution state of one call site.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramCallSite {
    /// Node key of the call instruction.
    pub call_site: SvfgArtifactKey,
    /// Best-known callee name (`<indirect>` when unresolved).
    pub callee_name: String,
    /// `true` when at least one target is analysed program code.
    pub resolved: bool,
    /// Function indices this call site can reach, sorted.
    pub callees: Vec<u32>,
}

/// One function record in a [`ProgramArtifact`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramFunction {
    /// Program-level function name.
    pub name: String,
    /// Source file, when the caller supplied a mapping.
    pub file: String,
    /// FNV-1a 64 over the language, name and parameter count.
    pub signature_hash: u64,
    /// Half-open range of this function's nodes in `ProgramArtifact::nodes`.
    pub node_range: (u32, u32),
    /// Relational summary, when the analysis produced one.
    pub summary: Option<ProgramSummary>,
    /// Resolved call sites, in discovery order.
    pub call_sites: Vec<ProgramCallSite>,
}

/// One node record in a [`ProgramArtifact`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramNode {
    /// Global node index (`0..nodes.len()`) referenced by edges.
    pub id: u32,
    /// Index into `ProgramArtifact::functions`.
    pub function: u32,
    /// Block identifier.
    pub block: u32,
    /// Instruction index (`None` for phi nodes).
    pub instr: Option<u32>,
    /// Variable identifier.
    pub var: u32,
    /// Role played by this node.
    pub kind: SvfgArtifactNodeKind,
    /// Source byte range `(start, end)` if available.
    pub span: Option<(u32, u32)>,
}

/// One directed, typed edge record in a [`ProgramArtifact`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramEdge {
    /// Global source node ID.
    pub from: u32,
    /// Global target node ID.
    pub to: u32,
    /// Semantic edge classification.
    pub class: ProgramEdgeClass,
}

/// Size of a [`ProgramArtifact`], for telemetry parity.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramArtifactSize {
    /// Number of node records.
    pub nodes: usize,
    /// Number of edge records.
    pub edges: usize,
    /// Edge records per class, in [`ProgramEdgeClass`] order, zero counts left out.
    pub edges_by_class: Vec<(ProgramEdgeClass, usize)>,
}

/// Canonical whole-program graph artifact (`svfg/v1` envelope).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramArtifact {
    /// Magic bytes ([`PROGRAM_MAGIC`]).
    pub magic: [u8; 6],
    /// Schema version ([`PROGRAM_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Compatibility fingerprint of the lowering / IR / SVFG schema.
    pub ir_fingerprint: u64,
    /// Source language identifier.
    pub language: String,
    /// Functions sorted by name.
    pub functions: Vec<ProgramFunction>,
    /// Nodes, grouped per function in name order, sorted by `(block, instr, var)`.
    pub nodes: Vec<ProgramNode>,
    /// Edges sorted by `(from, to, class)`.
    pub edges: Vec<ProgramEdge>,
    /// `true` when `Suppressed` edges must be skipped to reproduce the walk.
    pub suppressed_edges_excluded: bool,
}

impl ProgramArtifact {
    /// Count nodes and edges by class.
    #[must_use]
    pub fn size(&self) -> ProgramArtifactSize {
        let mut edges_by_class: Vec<(ProgramEdgeClass, usize)> = Vec::new();
        for edge in &self.edges {
            match edges_by_class.iter_mut().find(|(c, _)| *c == edge.class) {
                Some((_, count)) => *count += 1,
                None => edges_by_class.push((edge.class, 1)),
            }
        }
        edges_by_class.sort_by_key(|(c, _)| *c);
        ProgramArtifactSize {
            nodes: self.nodes.len(),
            edges: self.edges.len(),
            edges_by_class,
        }
    }
}
