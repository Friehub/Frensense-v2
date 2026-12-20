// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Whole-program artifact tests (#260): one source to sink flow through a
//! helper, one resolved and one unresolved callee.

use crate::analysis::forward::ProgramSvfg;
use crate::analysis::taint::config::TaintConfig;
use crate::graph::program::{
    PROGRAM_MAGIC, PROGRAM_SCHEMA_VERSION, ProgramArtifact, ProgramEdgeClass,
};
use crate::graph::svfg::artifact::{IR_FINGERPRINT, SvfgArtifactError};
use crate::harness::lower_source;
use crate::ir::function::FunctionIR;
use rustc_hash::FxHashMap;

const FILE: &str = "two_fn.ts";
const SOURCE: &str = "export function handle(req: any) { const x = req.query.id; return helper(x); }\nfunction helper(y: any) { sink(y); return y; }\n";

/// Lower the fixture and export the whole-program artifact.
fn export() -> ProgramArtifact {
    let fns = lower_source(FILE, SOURCE, "ts").expect("lower");
    let refs: FxHashMap<String, &FunctionIR> = fns.iter().map(|(k, v)| (k.clone(), v)).collect();
    let files: FxHashMap<String, String> =
        fns.keys().map(|k| (k.clone(), FILE.to_string())).collect();
    let prog = ProgramSvfg::new(&refs, &TaintConfig::default());
    prog.to_program_artifact(&files).expect("export")
}

#[test]
fn program_artifact_round_trips_the_interprocedural_graph() {
    let artifact = export();

    assert_eq!(artifact.magic, PROGRAM_MAGIC);
    assert_eq!(artifact.schema_version, PROGRAM_SCHEMA_VERSION);
    assert_eq!(artifact.ir_fingerprint, IR_FINGERPRINT);
    assert_eq!(artifact.language, "typescript");
    assert!(artifact.suppressed_edges_excluded);

    let names: Vec<&str> = artifact.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, vec!["handle", "helper"]);
    assert!(artifact.functions.iter().all(|f| f.file == FILE));

    // One resolved call (`helper` in `handle`) and one unresolved call
    // (`sink` in `helper`).
    let handle = &artifact.functions[0];
    let helper = &artifact.functions[1];
    assert_eq!(handle.call_sites.len(), 1);
    assert!(handle.call_sites[0].resolved);
    assert_eq!(handle.call_sites[0].callees, vec![1]);
    assert_eq!(helper.call_sites.len(), 1);
    assert!(!helper.call_sites[0].resolved);
    assert!(helper.call_sites[0].callees.is_empty());
    assert!(
        handle
            .summary
            .as_ref()
            .is_some_and(|s| s.param_taints_return == vec![true])
    );

    // The source-to-sink flow crosses exactly one call boundary.
    assert!(
        artifact
            .edges
            .iter()
            .any(|e| e.class == ProgramEdgeClass::ParamIn)
    );
    // The summary replaced the local pass-through edge; it stays labelled.
    assert!(
        artifact
            .edges
            .iter()
            .any(|e| e.class == ProgramEdgeClass::Suppressed)
    );

    // Node ranges tile the node list and nodes name their own function.
    let mut expected_start = 0;
    for (index, func) in artifact.functions.iter().enumerate() {
        let (start, end) = func.node_range;
        assert_eq!(start as usize, expected_start);
        for node in &artifact.nodes[start as usize..end as usize] {
            assert_eq!(node.function as usize, index);
        }
        expected_start = end as usize;
    }
    assert_eq!(expected_start, artifact.nodes.len());

    // Bytes are deterministic and decode back to the same artifact.
    let bytes = artifact.to_bytes().expect("to_bytes");
    assert_eq!(bytes, export().to_bytes().expect("to_bytes again"));
    let decoded = ProgramArtifact::from_bytes(&bytes).expect("from_bytes");
    assert_eq!(decoded, artifact);

    // Named errors on the envelope fields.
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        ProgramArtifact::from_bytes(&bad_magic),
        Err(SvfgArtifactError::InvalidMagic)
    );
    let mut bad_version = bytes.clone();
    bad_version[6..8].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(
        ProgramArtifact::from_bytes(&bad_version),
        Err(SvfgArtifactError::UnsupportedSchemaVersion { found: 99, .. })
    ));
    let mut bad_fp = bytes;
    bad_fp[8] ^= 0xff;
    assert!(matches!(
        ProgramArtifact::from_bytes(&bad_fp),
        Err(SvfgArtifactError::FingerprintMismatch { .. })
    ));
}

#[test]
fn program_artifact_size_matches_the_walked_graph() {
    let fns = lower_source(FILE, SOURCE, "ts").expect("lower");
    let refs: FxHashMap<String, &FunctionIR> = fns.iter().map(|(k, v)| (k.clone(), v)).collect();
    let files: FxHashMap<String, String> =
        fns.keys().map(|k| (k.clone(), FILE.to_string())).collect();
    let prog = ProgramSvfg::new(&refs, &TaintConfig::default());
    let artifact = prog.to_program_artifact(&files).expect("export");

    let node_count: usize = prog.functions.iter().map(|f| f.svfg.node_count()).sum();
    let local_edges: usize = prog.functions.iter().map(|f| f.svfg.edge_count()).sum();
    let cross_edges: usize = prog.cross_edges.values().map(Vec::len).sum();

    let size = artifact.size();
    assert_eq!(size.nodes, node_count);
    assert_eq!(size.edges, local_edges + cross_edges);
    assert_eq!(
        size.edges_by_class.iter().map(|(_, n)| n).sum::<usize>(),
        size.edges
    );
}

#[test]
fn program_v1_wire_bytes_are_pinned() {
    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/svfg-program-v1-two-fn.pgm"
    );
    let bytes = export().to_bytes().expect("to_bytes");

    let regenerate = std::env::vars_os().any(|(key, _)| key == "FRENSENSE_WRITE_PROGRAM_FIXTURE");
    if regenerate {
        std::fs::write(FIXTURE, &bytes).expect("write fixture");
        return;
    }

    let expected = std::fs::read(FIXTURE)
        .expect("read the pinned fixture (regenerate with FRENSENSE_WRITE_PROGRAM_FIXTURE=1)");
    assert_eq!(
        bytes.as_slice(),
        expected.as_slice(),
        "program artifact wire bytes changed: {} bytes now, {} pinned. Bump \
         PROGRAM_SCHEMA_VERSION and regenerate with FRENSENSE_WRITE_PROGRAM_FIXTURE=1 if this \
         is intended.",
        bytes.len(),
        expected.len()
    );
}
