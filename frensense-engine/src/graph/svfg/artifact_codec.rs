// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Canonical little-endian binary codec for [`SvfgArtifact`] (`svfg/v1`).

use super::EdgeClass;
use super::artifact::{
    IR_FINGERPRINT, MIN_SUPPORTED_SVFG_VERSION, SVFG_MAGIC, SVFG_SCHEMA_VERSION, SvfgArtifact,
    SvfgArtifactEdge, SvfgArtifactError, SvfgArtifactKey, SvfgArtifactNode, SvfgArtifactNodeKind,
};
use rustc_hash::FxHashSet;

impl SvfgArtifact {
    /// Encode this artifact into deterministic canonical bytes (`svfg/v1`).
    ///
    /// # Errors
    ///
    /// Returns [`SvfgArtifactError::IdOverflow`] when a count or string length
    /// does not fit its fixed `u32` wire field.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SvfgArtifactError> {
        let mut out = Vec::with_capacity(64 + self.nodes.len() * 32 + self.edges.len() * 9);
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&self.ir_fingerprint.to_le_bytes());
        write_str(&mut out, &self.language)?;
        write_str(&mut out, &self.file)?;
        write_str(&mut out, &self.function)?;

        let node_count = u32::try_from(self.nodes.len())
            .map_err(|_| SvfgArtifactError::IdOverflow { field: "nodes.len" })?;
        out.extend_from_slice(&node_count.to_le_bytes());
        for node in &self.nodes {
            out.extend_from_slice(&node.id.to_le_bytes());
            write_key(
                &mut out,
                SvfgArtifactKey {
                    block: node.block,
                    instr: node.instr,
                    var: node.var,
                },
            );
            write_kind(&mut out, &node.kind);
            match node.span {
                Some((s, e)) => {
                    out.push(1);
                    out.extend_from_slice(&s.to_le_bytes());
                    out.extend_from_slice(&e.to_le_bytes());
                }
                None => out.push(0),
            }
        }

        let edge_count = u32::try_from(self.edges.len())
            .map_err(|_| SvfgArtifactError::IdOverflow { field: "edges.len" })?;
        out.extend_from_slice(&edge_count.to_le_bytes());
        for edge in &self.edges {
            out.extend_from_slice(&edge.from.to_le_bytes());
            out.extend_from_slice(&edge.to.to_le_bytes());
            out.push(edge_class_tag(edge.class));
        }
        Ok(out)
    }

    /// Decode and validate an [`SvfgArtifact`] from canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns a named [`SvfgArtifactError`] for a wrong magic, schema version
    /// or fingerprint, a truncated payload, an invalid tag, or an edge endpoint
    /// outside `nodes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SvfgArtifactError> {
        Self::from_bytes_with_max_version(bytes, SVFG_SCHEMA_VERSION)
    }

    pub(crate) fn from_bytes_with_max_version(
        bytes: &[u8],
        max_supported: u16,
    ) -> Result<Self, SvfgArtifactError> {
        let mut cursor = Cursor::new(bytes);
        let magic = cursor.read_array::<6>()?;
        if magic != SVFG_MAGIC {
            return Err(SvfgArtifactError::InvalidMagic);
        }
        let schema_version = cursor.read_u16()?;
        if schema_version < MIN_SUPPORTED_SVFG_VERSION || schema_version > max_supported {
            return Err(SvfgArtifactError::UnsupportedSchemaVersion {
                found: schema_version,
                min_supported: MIN_SUPPORTED_SVFG_VERSION,
                max_supported,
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
        let file = cursor.read_str()?;
        let function = cursor.read_str()?;

        let node_count = cursor.read_u32()? as usize;
        let mut seen_ids = FxHashSet::with_capacity_and_hasher(node_count, Default::default());
        let mut seen_keys = FxHashSet::with_capacity_and_hasher(node_count, Default::default());
        let mut nodes = Vec::with_capacity(node_count);

        for _ in 0..node_count {
            let id = cursor.read_u32()?;
            let key = read_key(&mut cursor)?;
            let kind = read_kind(&mut cursor)?;
            let span = match cursor.read_u8()? {
                0 => None,
                1 => Some((cursor.read_u32()?, cursor.read_u32()?)),
                tag => return Err(SvfgArtifactError::InvalidTag { kind: "span", tag }),
            };
            if !seen_ids.insert(id) || !seen_keys.insert(key) {
                return Err(SvfgArtifactError::DuplicateNode);
            }
            nodes.push(SvfgArtifactNode {
                id,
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
            if !seen_ids.contains(&from) || !seen_ids.contains(&to) {
                return Err(SvfgArtifactError::InvalidEdgeEndpoint);
            }
            let class = decode_edge_class(cursor.read_u8()?)?;
            edges.push(SvfgArtifactEdge { from, to, class });
        }

        if !cursor.is_empty() {
            return Err(SvfgArtifactError::TruncatedPayload);
        }

        Ok(Self {
            magic,
            schema_version,
            ir_fingerprint: fp,
            language,
            file,
            function,
            nodes,
            edges,
        })
    }
}

pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SvfgArtifactError> {
        let Some((head, tail)) = self.buf.split_at_checked(n) else {
            return Err(SvfgArtifactError::TruncatedPayload);
        };
        self.buf = tail;
        Ok(head)
    }

    pub(crate) fn read_array<const N: usize>(&mut self) -> Result<[u8; N], SvfgArtifactError> {
        let bytes = self.take(N)?;
        bytes
            .try_into()
            .map_err(|_| SvfgArtifactError::TruncatedPayload)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, SvfgArtifactError> {
        Ok(self.read_array::<1>()?[0])
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, SvfgArtifactError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, SvfgArtifactError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, SvfgArtifactError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    pub(crate) fn read_str(&mut self) -> Result<String, SvfgArtifactError> {
        let len = self.read_u32()? as usize;
        let bytes = self.take(len)?;
        let s = std::str::from_utf8(bytes).map_err(|_| SvfgArtifactError::InvalidUtf8)?;
        Ok(s.to_string())
    }
}

pub(crate) fn write_str(out: &mut Vec<u8>, s: &str) -> Result<(), SvfgArtifactError> {
    let len =
        u32::try_from(s.len()).map_err(|_| SvfgArtifactError::IdOverflow { field: "str.len" })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

pub(crate) fn write_key(out: &mut Vec<u8>, key: SvfgArtifactKey) {
    out.extend_from_slice(&key.block.to_le_bytes());
    match key.instr {
        Some(i) => {
            out.push(1);
            out.extend_from_slice(&i.to_le_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&key.var.to_le_bytes());
}

pub(crate) fn read_key(cursor: &mut Cursor<'_>) -> Result<SvfgArtifactKey, SvfgArtifactError> {
    let block = cursor.read_u32()?;
    let instr = match cursor.read_u8()? {
        0 => None,
        1 => Some(cursor.read_u32()?),
        tag => return Err(SvfgArtifactError::InvalidTag { kind: "instr", tag }),
    };
    let var = cursor.read_u32()?;
    Ok(SvfgArtifactKey { block, instr, var })
}

pub(crate) fn write_kind(out: &mut Vec<u8>, kind: &SvfgArtifactNodeKind) {
    match kind {
        SvfgArtifactNodeKind::Phi => out.push(0),
        SvfgArtifactNodeKind::InstrDef => out.push(1),
        SvfgArtifactNodeKind::InstrUse => out.push(2),
        SvfgArtifactNodeKind::FormalParam => out.push(3),
        SvfgArtifactNodeKind::ActualArg {
            call_site,
            arg_index,
        } => {
            out.push(4);
            write_key(out, *call_site);
            out.extend_from_slice(&arg_index.to_le_bytes());
        }
        SvfgArtifactNodeKind::ActualRet { call_site } => {
            out.push(5);
            write_key(out, *call_site);
        }
        SvfgArtifactNodeKind::FormalRet => out.push(6),
    }
}

pub(crate) fn read_kind(
    cursor: &mut Cursor<'_>,
) -> Result<SvfgArtifactNodeKind, SvfgArtifactError> {
    Ok(match cursor.read_u8()? {
        0 => SvfgArtifactNodeKind::Phi,
        1 => SvfgArtifactNodeKind::InstrDef,
        2 => SvfgArtifactNodeKind::InstrUse,
        3 => SvfgArtifactNodeKind::FormalParam,
        4 => SvfgArtifactNodeKind::ActualArg {
            call_site: read_key(cursor)?,
            arg_index: cursor.read_u32()?,
        },
        5 => SvfgArtifactNodeKind::ActualRet {
            call_site: read_key(cursor)?,
        },
        6 => SvfgArtifactNodeKind::FormalRet,
        tag => {
            return Err(SvfgArtifactError::InvalidTag {
                kind: "node_kind",
                tag,
            });
        }
    })
}

fn edge_class_tag(class: EdgeClass) -> u8 {
    match class {
        EdgeClass::DefUse => 0,
        EdgeClass::IntraInstr => 1,
        EdgeClass::Mem => 2,
        EdgeClass::Heap => 3,
        EdgeClass::BufferBuiltin => 4,
        EdgeClass::ParamIn => 5,
        EdgeClass::ParamOut => 6,
        EdgeClass::Receiver => 7,
        EdgeClass::Suppressed => 8,
    }
}

fn decode_edge_class(tag: u8) -> Result<EdgeClass, SvfgArtifactError> {
    Ok(match tag {
        0 => EdgeClass::DefUse,
        1 => EdgeClass::IntraInstr,
        2 => EdgeClass::Mem,
        3 => EdgeClass::Heap,
        4 => EdgeClass::BufferBuiltin,
        5 => EdgeClass::ParamIn,
        6 => EdgeClass::ParamOut,
        7 => EdgeClass::Receiver,
        8 => EdgeClass::Suppressed,
        _ => {
            return Err(SvfgArtifactError::InvalidTag {
                kind: "edge_class",
                tag,
            });
        }
    })
}
