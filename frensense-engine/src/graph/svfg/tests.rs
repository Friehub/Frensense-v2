// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for public SVFG surface stabilization (#263-#266).

use super::{NodeKey, NodeKind, Svfg, SvfgBuilder};
use crate::analysis::forward::ProgramSvfg;
use crate::analysis::taint::config::TaintConfig;
use crate::harness::lower_source;
use crate::ir::function::{
    BlockId, FunctionIR, Instruction, Operand, Terminator, VarId, VarMetadata,
};
use rustc_hash::FxHashMap;

fn dummy_meta(name: &str) -> VarMetadata {
    VarMetadata {
        source_name: Some(name.to_string()),
        type_name: None,
        byte_range: None,
        is_memory_state: false,
        object_keys: Vec::new(),
        declared: false,
    }
}

/// Build an IR function `fn(x) { y = x; z = y; return z }` with explicit block
/// / variable ordering so `Svfg` equality and traversal are directly testable.
fn linear_ir(name: &str) -> FunctionIR {
    let mut ir = FunctionIR::new(name.into());
    let entry = ir.entry_block;
    let x = ir.new_var(dummy_meta("x"));
    ir.parameters.push(x);
    let y = ir.new_var(dummy_meta("y"));
    let z = ir.new_var(dummy_meta("z"));
    ir.push_instruction(
        entry,
        Instruction::Assign {
            dest: y,
            src: Operand::Var(x),
        },
    );
    ir.push_instruction(
        entry,
        Instruction::Assign {
            dest: z,
            src: Operand::Var(y),
        },
    );
    ir.set_terminator(
        entry,
        Terminator::Return {
            src: Some(Operand::Var(z)),
        },
    );
    ir
}

#[test]
fn public_traversal_walks_edges_and_handles_missing_keys() {
    let fns = lower_source(
        "sample.ts",
        "export function handler(input: string) { return sink(input); }",
        "ts",
    )
    .expect("lower");
    let refs: FxHashMap<String, &FunctionIR> = fns.iter().map(|(k, v)| (k.clone(), v)).collect();
    let prog = ProgramSvfg::new(&refs, &TaintConfig::default());
    let entry = prog
        .functions
        .iter()
        .find(|f| f.name == "handler")
        .expect("handler function");
    let svfg = &entry.svfg;

    assert!(svfg.node_count() > 0);
    assert!(svfg.edge_count() > 0);
    assert_eq!(svfg.nodes().count(), svfg.node_count());

    let param_key = svfg
        .nodes()
        .find(|n| n.kind == NodeKind::FormalParam && entry.ir.var_name(n.key.var) == "input")
        .map(|n| n.key)
        .expect("input parameter node");

    let succs: Vec<NodeKey> = svfg.successors(&param_key).collect();
    assert!(!succs.is_empty(), "param node should have outgoing edges");

    for succ in &succs {
        let preds: Vec<NodeKey> = svfg.predecessors(succ).collect();
        assert!(
            preds.contains(&param_key),
            "predecessors should mirror successors"
        );
        // Instruction-attached nodes resolve back to an IR instruction.
        if succ.instr_idx.is_some()
            && succ.instr_idx < Some(entry.ir.blocks[&succ.block].instructions.len())
        {
            assert!(succ.instruction(entry.ir).is_some());
        }
    }

    // Missing keys yield empty iterators without panicking (#264).
    let missing = NodeKey::instr(BlockId(9999), 9999, VarId(9999));
    assert_eq!(svfg.successors(&missing).count(), 0);
    assert_eq!(svfg.predecessors(&missing).count(), 0);
    assert!(missing.instruction(entry.ir).is_none());
}

#[test]
fn structural_equality_is_order_independent_and_edge_sensitive() {
    let ir_a = linear_ir("f");
    let ir_b = linear_ir("f");

    let (graph_a, _) = SvfgBuilder::new(&ir_a).build();
    let (graph_b, _) = SvfgBuilder::new(&ir_b).build();
    assert_eq!(graph_a, graph_b);

    // Build two identical graphs directly with opposite insertion orders.
    let k1 = NodeKey::instr(BlockId(0), 0, VarId(1));
    let k2 = NodeKey::instr(BlockId(0), 1, VarId(2));
    let k3 = NodeKey::instr(BlockId(0), 2, VarId(3));

    let mut forward = Svfg::default();
    forward.ensure_node(k1, NodeKind::InstrDef);
    forward.ensure_node(k2, NodeKind::InstrUse);
    forward.ensure_node(k3, NodeKind::InstrDef);
    forward.add_edge(k1, k2);
    forward.add_edge(k2, k3);
    forward.add_edge(k1, k3);

    let mut reversed = Svfg::default();
    reversed.ensure_node(k3, NodeKind::InstrDef);
    reversed.ensure_node(k2, NodeKind::InstrUse);
    reversed.ensure_node(k1, NodeKind::InstrDef);
    reversed.add_edge(k1, k3);
    reversed.add_edge(k2, k3);
    reversed.add_edge(k1, k2);

    assert_eq!(forward, reversed);

    // Mutating a single edge breaks equality.
    let mut mutated = reversed.clone();
    mutated.add_edge(k3, k1);
    assert_ne!(forward, mutated);
}

#[cfg(feature = "serialize")]
#[test]
fn canonical_serialization_is_byte_deterministic_and_deduped() {
    use super::wire::WireSvfg;

    let k1 = NodeKey::instr(BlockId(0), 0, VarId(1));
    let k2 = NodeKey::instr(BlockId(0), 1, VarId(2));
    let k3 = NodeKey::phi(BlockId(1), VarId(3));

    let mut g1 = Svfg::default();
    g1.ensure_node(k1, NodeKind::FormalParam);
    g1.ensure_node(k2, NodeKind::InstrUse);
    g1.ensure_node(k3, NodeKind::Phi);
    g1.add_edge(k1, k2);
    g1.add_edge(k2, k3);
    g1.add_edge(k1, k3);

    let mut g2 = Svfg::default();
    g2.ensure_node(k3, NodeKind::Phi);
    g2.ensure_node(k1, NodeKind::FormalParam);
    g2.ensure_node(k2, NodeKind::InstrUse);
    g2.add_edge(k1, k3);
    g2.add_edge(k2, k3);
    g2.add_edge(k1, k2);

    let bytes1 = bincode::serialize(&g1).expect("serialize g1");
    let bytes2 = bincode::serialize(&g2).expect("serialize g2");
    assert_eq!(
        bytes1, bytes2,
        "different insertion order must yield identical wire bytes"
    );

    let wire: WireSvfg = bincode::deserialize(&bytes1).expect("decode WireSvfg");
    assert_eq!(wire.nodes.len(), g1.node_count());
    assert_eq!(
        wire.edges.len(),
        g1.edge_count(),
        "wire artifact must emit each edge once (no predecessor/successor double counting)"
    );
    assert_eq!(wire.edges.len(), 3);

    let roundtrip: Svfg = bincode::deserialize(&bytes1).expect("decode Svfg");
    assert_eq!(roundtrip, g1);

    // Also verify real lowered functions round-trip identically.
    let fns = lower_source(
        "sample.ts",
        "export function route(req: any) { const q = req.query.id; return exec(q); }",
        "ts",
    )
    .expect("lower");
    let ir = fns.get("route").expect("route fn");
    let (svfg_a, _) = SvfgBuilder::new(ir).build();
    let (svfg_b, _) = SvfgBuilder::new(ir).build();
    let bin_a = bincode::serialize(&svfg_a).expect("serialize a");
    let bin_b = bincode::serialize(&svfg_b).expect("serialize b");
    assert_eq!(bin_a, bin_b);
    let decoded: Svfg = bincode::deserialize(&bin_a).expect("roundtrip");
    assert_eq!(decoded, svfg_a);
}

#[cfg(feature = "serialize")]
#[test]
fn wire_deserialization_rejects_out_of_range_edges() {
    use super::EdgeClass;
    use super::wire::{WireNode, WireNodeKey, WireNodeKind, WireSvfg};

    let bad = WireSvfg {
        nodes: vec![WireNode {
            key: WireNodeKey {
                block: 0,
                instr_idx: Some(0),
                var: 0,
            },
            kind: WireNodeKind::InstrDef,
        }],
        edges: vec![(0, 99, EdgeClass::DefUse)],
    };
    let bytes = bincode::serialize(&bad).expect("serialize bad wire");
    let err = bincode::deserialize::<Svfg>(&bytes).expect_err("must reject bad target index");
    assert!(
        err.to_string().contains("out of range"),
        "unexpected error message: {err}"
    );
}

#[test]
fn every_reserved_key_round_trips_through_the_artifact() {
    use super::artifact::{decode_key, encode_key};
    let block = BlockId(0);
    let var = VarId(1);
    let keys = [
        NodeKey::instr(block, 3, var),
        NodeKey::call_site(block, 3),
        NodeKey::terminator_use(block, var),
        NodeKey::param(block, 0, var),
        NodeKey::param(block, 512, var),
    ];
    for key in keys {
        let encoded = encode_key(key).expect("a reserved key fits the u32 band");
        assert_eq!(decode_key(encoded), key, "role: {:?}", key.role());
    }
    assert_eq!(
        NodeKey::instr(block, 3, var).role(),
        super::KeyRole::Var
    );
    assert_eq!(NodeKey::call_site(block, 3).role(), super::KeyRole::CallSite);
    assert_eq!(
        NodeKey::terminator_use(block, var).role(),
        super::KeyRole::TerminatorUse
    );
    assert_eq!(
        NodeKey::param(block, 7, var).role(),
        super::KeyRole::Param { slot: 7 }
    );
}

#[cfg(feature = "serialize")]
#[test]
fn a_receiver_is_u32_max_in_every_serialized_form() {
    use super::artifact::{SvfgArtifactNodeKind, encode_kind};
    use super::wire::WireNodeKind;
    use super::ArgSlot;
    let kind = NodeKind::ActualArg {
        call_site: NodeKey::instr(BlockId(0), 0, VarId(0)),
        arg_index: ArgSlot::Receiver,
    };
    match encode_kind(&kind).expect("artifact kind") {
        SvfgArtifactNodeKind::ActualArg { arg_index, .. } => assert_eq!(arg_index, u32::MAX),
        other => panic!("wrong artifact kind: {other:?}"),
    }
    match WireNodeKind::from(&kind) {
        WireNodeKind::ActualArg { arg_index, .. } => assert_eq!(arg_index, u32::MAX),
        other => panic!("wrong serde kind: {other:?}"),
    }
}

#[test]
fn ir_fingerprint_is_committed() {
    use super::artifact::{IR_FINGERPRINT, ir_fingerprint};
    let computed = ir_fingerprint();
    assert_eq!(
        computed, IR_FINGERPRINT,
        "IR/SVFG schema changed: computed 0x{computed:016x}, committed 0x{IR_FINGERPRINT:016x}"
    );
}

#[test]
fn svfg_v1_artifact_round_trips_deterministically_with_typed_edges() {
    use super::EdgeClass;
    use super::artifact::{
        IR_FINGERPRINT, SVFG_MAGIC, SVFG_SCHEMA_VERSION, SvfgArtifact, SvfgArtifactError,
    };

    let fns = lower_source(
        "fixture.ts",
        "export function flow(b: any) { const a = b; obj.x = a; return sink(obj.x); }",
        "ts",
    )
    .expect("lower");
    let ir = fns.get("flow").expect("flow fn");
    let (svfg, _) = SvfgBuilder::new(ir).build();

    let artifact_a = svfg.to_artifact(ir, "fixture.ts").expect("to_artifact a");
    let artifact_b = svfg.to_artifact(ir, "fixture.ts").expect("to_artifact b");

    assert_eq!(artifact_a.magic, SVFG_MAGIC);
    assert_eq!(artifact_a.schema_version, SVFG_SCHEMA_VERSION);
    assert_eq!(artifact_a.ir_fingerprint, IR_FINGERPRINT);
    assert_eq!(artifact_a.language, "typescript");
    assert_eq!(artifact_a.file, "fixture.ts");
    assert_eq!(artifact_a.function, "flow");
    assert_eq!(artifact_a.nodes.len(), svfg.node_count());
    assert_eq!(artifact_a.edges.len(), svfg.edge_count());

    // Typed edges distinguish def_use, intra_instr, and heap classes.
    assert!(
        artifact_a
            .edges
            .iter()
            .any(|e| e.class == EdgeClass::DefUse)
    );
    assert!(
        artifact_a
            .edges
            .iter()
            .any(|e| e.class == EdgeClass::IntraInstr)
    );
    assert!(artifact_a.edges.iter().any(|e| e.class == EdgeClass::Heap));
    assert!(artifact_a.nodes.iter().any(|n| n.span.is_some()));

    // Canonical bytes are byte-identical across builds.
    let bytes_a = artifact_a.to_bytes().expect("to_bytes a");
    let bytes_b = artifact_b.to_bytes().expect("to_bytes b");
    assert_eq!(bytes_a, bytes_b);

    // v1 reader accepts v1, and simulated v2 reader accepts v1.
    let decoded_v1 = SvfgArtifact::from_bytes(&bytes_a).expect("decode v1");
    assert_eq!(decoded_v1, artifact_a);
    let decoded_v2 = SvfgArtifact::from_bytes_with_max_version(&bytes_a, 2).expect("v2 reads v1");
    assert_eq!(decoded_v2, artifact_a);

    // Reconstructed runtime Svfg preserves structure and edge classes.
    let rebuilt = decoded_v1.to_svfg().expect("to_svfg");
    assert_eq!(rebuilt, svfg);

    // Named error on mismatched fingerprint.
    let mut bad_fp = bytes_a.clone();
    bad_fp[8] ^= 0xff;
    assert!(matches!(
        SvfgArtifact::from_bytes(&bad_fp),
        Err(SvfgArtifactError::FingerprintMismatch { .. })
    ));

    // Named error on unsupported schema version.
    let mut bad_ver = bytes_a.clone();
    bad_ver[6..8].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(
        SvfgArtifact::from_bytes(&bad_ver),
        Err(SvfgArtifactError::UnsupportedSchemaVersion { found: 99, .. })
    ));

    // Named error on invalid magic header.
    let mut bad_magic = bytes_a;
    bad_magic[0] = b'X';
    assert_eq!(
        SvfgArtifact::from_bytes(&bad_magic),
        Err(SvfgArtifactError::InvalidMagic)
    );
}

// ---------------------------------------------------------------------------
// svfg/v1 wire bytes are pinned
// ---------------------------------------------------------------------------

/// Bytes of one `svfg/v1` artifact for a fixed input.
fn golden_fixture_bytes() -> Vec<u8> {
    let fns = lower_source(
        "fixture.ts",
        "export function flow(b: any) { const a = b; obj.x = a; return sink(obj.x); }",
        "ts",
    )
    .expect("lower");
    let ir = fns.get("flow").expect("flow fn");
    let (svfg, _) = SvfgBuilder::new(ir).build();
    svfg.to_artifact(ir, "fixture.ts")
        .expect("to_artifact")
        .to_bytes()
        .expect("to_bytes")
}

/// The wire encoding is a contract: a change to any tag, field order or width
/// must be a deliberate schema change, not a silent re-encode of the same
/// version.
///
/// The fingerprint cannot catch this on its own, because it hashes a described
/// tag list rather than the encoder itself. These bytes come from the encoder,
/// so every wire change shows up here as a byte diff.
///
/// If the change is intended: bump `SVFG_SCHEMA_VERSION`, regenerate the
/// fixture with `FRENSENSE_WRITE_SVFG_FIXTURE=1`, and say so in the engine
/// changelog (which `format-ratchet.py` also checks).
#[test]
fn svfg_v1_wire_bytes_are_pinned() {
    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/svfg-v1-flow.svfg"
    );
    let bytes = golden_fixture_bytes();

    let regenerate = std::env::vars_os().any(|(key, _)| key == "FRENSENSE_WRITE_SVFG_FIXTURE");
    if regenerate {
        std::fs::write(FIXTURE, &bytes).expect("write fixture");
        return;
    }

    let expected = std::fs::read(FIXTURE)
        .expect("read the pinned fixture (regenerate with FRENSENSE_WRITE_SVFG_FIXTURE=1)");
    assert_eq!(
        bytes.as_slice(),
        expected.as_slice(),
        "svfg/v1 wire bytes changed: {} bytes now, {} pinned. Bump SVFG_SCHEMA_VERSION \
         and regenerate with FRENSENSE_WRITE_SVFG_FIXTURE=1 if this is intended.",
        bytes.len(),
        expected.len()
    );
}
