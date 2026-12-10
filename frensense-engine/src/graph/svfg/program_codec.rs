// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Canonical little-endian binary codec for [`ProgramArtifact`] (#260).
//!
//! The header is the `svfg/v1` header from #259: magic, `schema_version`,
//! `ir_fingerprint`. The payload is `functions[]`, then `nodes[]`, then
//! `edges[]`, then the suppressed-edge flag. Every record is fixed width
//! except strings, which carry a `u32` byte length.

use crate::graph::program::{
    PROGRAM_MAGIC, PROGRAM_SCHEMA_VERSION, ProgramArtifact, ProgramCallSite, ProgramEdge,
    ProgramEdgeClass, ProgramFunction, ProgramNode, ProgramSummary,
};
use crate::graph::svfg::artifact::{
    IR_FINGERPRINT, MIN_SUPPORTED_SVFG_VERSION, SvfgArtifactError, SvfgArtifactKey,
};
use crate::graph::svfg::artifact_codec::{
    Cursor, read_key, read_kind, write_key, write_kind, write_str,
};

impl ProgramArtifact {
    /// Encode this artifact into deterministic canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SvfgArtifactError::IdOverflow`] when a count or string length
    /// does not fit its fixed `u32` wire field.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SvfgArtifactError> {
        let mut out = Vec::with_capacity(128 + self.nodes.len() * 32 + self.edges.len() * 9);
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&self.ir_fingerprint.to_le_bytes());
        write_str(&mut out, &self.language)?;

        write_len(&mut out, self.functions.len(), "functions.len")?;
        for func in &self.functions {
            write_str(&mut out, &func.name)?;
            write_str(&mut out, &func.file)?;
            out.extend_from_slice(&func.signature_hash.to_le_bytes());
            out.extend_from_slice(&func.node_range.0.to_le_bytes());
            out.extend_from_slice(&func.node_range.1.to_le_bytes());
            write_summary(&mut out, func.summary.as_ref())?;
            write_len(&mut out, func.call_sites.len(), "call_sites.len")?;
            for site in &func.call_sites {
                write_key(&mut out, site.call_site);
                write_str(&mut out, &site.callee_name)?;
                out.push(u8::from(site.resolved));
                write_len(&mut out, site.callees.len(), "callees.len")?;
                for id in &site.callees {
                    out.extend_from_slice(&id.to_le_bytes());
                }
            }
        }

        write_len(&mut out, self.nodes.len(), "nodes.len")?;
        for node in &self.nodes {
            out.extend_from_slice(&node.id.to_le_bytes());
            out.extend_from_slice(&node.function.to_le_bytes());
            write_key(
                &mut out,
                SvfgArtifactKey {
                    block: node.block,
                    instr: node.instr,
                    var: node.var,
                },
            );
            write_kind(&mut out, &node.kind);
            write_span(&mut out, node.span);
        }

        write_len(&mut out, self.edges.len(), "edges.len")?;
        for edge in &self.edges {
            out.extend_from_slice(&edge.from.to_le_bytes());
            out.extend_from_slice(&edge.to.to_le_bytes());
            out.push(edge_class_tag(edge.class));
        }
        out.push(u8::from(self.suppressed_edges_excluded));
        Ok(out)
    }

    /// Decode and validate a [`ProgramArtifact`] from canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns a named [`SvfgArtifactError`] for a wrong magic, schema version
    /// or fingerprint, a truncated payload, an invalid tag, an endpoint outside
    /// `nodes`, or a function range that does not tile `nodes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SvfgArtifactError> {
        let mut cursor = Cursor::new(bytes);
        let magic = cursor.read_array::<6>()?;
        if magic != PROGRAM_MAGIC {
            return Err(SvfgArtifactError::InvalidMagic);
        }
        let schema_version = cursor.read_u16()?;
        if schema_version < MIN_SUPPORTED_SVFG_VERSION || schema_version > PROGRAM_SCHEMA_VERSION {
            return Err(SvfgArtifactError::UnsupportedSchemaVersion {
                found: schema_version,
                min_supported: MIN_SUPPORTED_SVFG_VERSION,
                max_supported: PROGRAM_SCHEMA_VERSION,
            });
        }
        let fp = cursor.read_u64()?;
        if fp != IR_FINGERPRINT {
            return Err(SvfgArtifactError::FingerprintMismatch {
                found: fp,
                expected: IR_FINGERPRINT,
            });
        }
        let language = cursor.read_str()?;

        let function_count = cursor.read_u32()? as usize;
        let mut functions = Vec::with_capacity(function_count);
        for _ in 0..function_count {
            functions.push(read_function(&mut cursor)?);
        }

        let node_count = cursor.read_u32()? as usize;
        let mut nodes = Vec::with_capacity(node_count);
        for _ in 0..node_count {
            let id = cursor.read_u32()?;
            let function = cursor.read_u32()?;
            let key = read_key(&mut cursor)?;
            let kind = read_kind(&mut cursor)?;
            let span = read_span(&mut cursor)?;
            nodes.push(ProgramNode {
                id,
                function,
                block: key.block,
                instr: key.instr,
                var: key.var,
                kind,
                span,
            });
        }

        let edge_count = cursor.read_u32()? as usize;
        let mut edges = Vec::with_capacity(edge_count);
        for _ in 0..edge_count {
            let from = cursor.read_u32()?;
            let to = cursor.read_u32()?;
            if from as usize >= node_count || to as usize >= node_count {
                return Err(SvfgArtifactError::InvalidEdgeEndpoint);
            }
            let class = decode_edge_class(cursor.read_u8()?)?;
            edges.push(ProgramEdge { from, to, class });
        }
        let suppressed_edges_excluded = match cursor.read_u8()? {
            0 => false,
            1 => true,
            tag => return Err(SvfgArtifactError::InvalidTag { kind: "flag", tag }),
        };
        if !cursor.is_empty() {
            return Err(SvfgArtifactError::TruncatedPayload);
        }

        validate(&functions, &nodes, node_count)?;

        Ok(Self {
            magic,
            schema_version,
            ir_fingerprint: fp,
            language,
            functions,
            nodes,
            edges,
            suppressed_edges_excluded,
        })
    }
}

/// Check that each node names a function and that ranges tile `nodes` exactly.
fn validate(
    functions: &[ProgramFunction],
    nodes: &[ProgramNode],
    node_count: usize,
) -> Result<(), SvfgArtifactError> {
    let mut expected_start = 0u32;
    for (index, func) in functions.iter().enumerate() {
        let (start, end) = func.node_range;
        if start != expected_start || end < start || end as usize > node_count {
            return Err(SvfgArtifactError::InvalidNodeRange);
        }
        let span = nodes.iter().take(end as usize).skip(start as usize);
        for (expected_id, node) in (start..).zip(span) {
            if node.id != expected_id || node.function as usize != index {
                return Err(SvfgArtifactError::InvalidFunctionIndex);
            }
        }
        expected_start = end;
    }
    if expected_start as usize != node_count {
        return Err(SvfgArtifactError::InvalidNodeRange);
    }
    Ok(())
}

fn read_function(cursor: &mut Cursor<'_>) -> Result<ProgramFunction, SvfgArtifactError> {
    let name = cursor.read_str()?;
    let file = cursor.read_str()?;
    let signature_hash = cursor.read_u64()?;
    let start = cursor.read_u32()?;
    let end = cursor.read_u32()?;
    let summary = read_summary(cursor)?;
    let call_count = cursor.read_u32()? as usize;
    let mut call_sites = Vec::with_capacity(call_count);
    for _ in 0..call_count {
        let call_site = read_key(cursor)?;
        let callee_name = cursor.read_str()?;
        let resolved = match cursor.read_u8()? {
            0 => false,
            1 => true,
            tag => {
                return Err(SvfgArtifactError::InvalidTag {
                    kind: "resolved",
                    tag,
                });
            }
        };
        let callee_count = cursor.read_u32()? as usize;
        let mut callees = Vec::with_capacity(callee_count);
        for _ in 0..callee_count {
            callees.push(cursor.read_u32()?);
        }
        call_sites.push(ProgramCallSite {
            call_site,
            callee_name,
            resolved,
            callees,
        });
    }
    Ok(ProgramFunction {
        name,
        file,
        signature_hash,
        node_range: (start, end),
        summary,
        call_sites,
    })
}

fn write_summary(
    out: &mut Vec<u8>,
    summary: Option<&ProgramSummary>,
) -> Result<(), SvfgArtifactError> {
    match summary {
        Some(summary) => {
            out.push(1);
            write_len(out, summary.param_taints_return.len(), "summary.len")?;
            for tainted in &summary.param_taints_return {
                out.push(u8::from(*tainted));
            }
            out.push(u8::from(summary.partial));
        }
        None => out.push(0),
    }
    Ok(())
}

fn read_summary(cursor: &mut Cursor<'_>) -> Result<Option<ProgramSummary>, SvfgArtifactError> {
    match cursor.read_u8()? {
        0 => Ok(None),
        1 => {
            let len = cursor.read_u32()? as usize;
            let mut param_taints_return = Vec::with_capacity(len);
            for _ in 0..len {
                match cursor.read_u8()? {
                    0 => param_taints_return.push(false),
                    1 => param_taints_return.push(true),
                    tag => return Err(SvfgArtifactError::InvalidTag { kind: "taint", tag }),
                }
            }
            let partial = match cursor.read_u8()? {
                0 => false,
                1 => true,
                tag => {
                    return Err(SvfgArtifactError::InvalidTag {
                        kind: "partial",
                        tag,
                    });
                }
            };
            Ok(Some(ProgramSummary {
                param_taints_return,
                partial,
            }))
        }
        tag => Err(SvfgArtifactError::InvalidTag {
            kind: "summary",
            tag,
        }),
    }
}

fn write_span(out: &mut Vec<u8>, span: Option<(u32, u32)>) {
    match span {
        Some((start, end)) => {
            out.push(1);
            out.extend_from_slice(&start.to_le_bytes());
            out.extend_from_slice(&end.to_le_bytes());
        }
        None => out.push(0),
    }
}

/// Optional `(start, end)` byte range, as read from the wire.
type WireSpan = Option<(u32, u32)>;

fn read_span(cursor: &mut Cursor<'_>) -> Result<WireSpan, SvfgArtifactError> {
    Ok(match cursor.read_u8()? {
        0 => None,
        1 => Some((cursor.read_u32()?, cursor.read_u32()?)),
        tag => return Err(SvfgArtifactError::InvalidTag { kind: "span", tag }),
    })
}

fn write_len(out: &mut Vec<u8>, len: usize, field: &'static str) -> Result<(), SvfgArtifactError> {
    let len = u32::try_from(len).map_err(|_| SvfgArtifactError::IdOverflow { field })?;
    out.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

fn edge_class_tag(class: ProgramEdgeClass) -> u8 {
    match class {
        ProgramEdgeClass::DefUse => 0,
        ProgramEdgeClass::IntraInstr => 1,
        ProgramEdgeClass::Mem => 2,
        ProgramEdgeClass::Heap => 3,
        ProgramEdgeClass::BufferBuiltin => 4,
        ProgramEdgeClass::ParamIn => 5,
        ProgramEdgeClass::ParamOut => 6,
        ProgramEdgeClass::Receiver => 7,
        ProgramEdgeClass::HeapCross => 8,
        ProgramEdgeClass::Closure => 9,
        ProgramEdgeClass::Suppressed => 10,
    }
}

fn decode_edge_class(tag: u8) -> Result<ProgramEdgeClass, SvfgArtifactError> {
    Ok(match tag {
        0 => ProgramEdgeClass::DefUse,
        1 => ProgramEdgeClass::IntraInstr,
        2 => ProgramEdgeClass::Mem,
        3 => ProgramEdgeClass::Heap,
        4 => ProgramEdgeClass::BufferBuiltin,
        5 => ProgramEdgeClass::ParamIn,
        6 => ProgramEdgeClass::ParamOut,
        7 => ProgramEdgeClass::Receiver,
        8 => ProgramEdgeClass::HeapCross,
        9 => ProgramEdgeClass::Closure,
        10 => ProgramEdgeClass::Suppressed,
        _ => {
            return Err(SvfgArtifactError::InvalidTag {
                kind: "program_edge_class",
                tag,
            });
        }
    })
}
