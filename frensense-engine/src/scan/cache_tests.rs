// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Warm-cache equality (#262): the second scan over the same tree reads the
//! store, edits invalidate one file, and the program is the same either way.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::graph::store::GraphStore;
use crate::scan::ProgramBuilder;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let unique = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let mut name = String::from("frensense-cache-");
        name.push_str(&std::process::id().to_string());
        name.push('-');
        name.push_str(&unique.to_string());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const A_TS: &str = "export function a(req: any) { return req.body.x; }\n";
const B_TS: &str = "export function b(req: any) { return helper(req.body.y); }\nfunction helper(v: any) { return v; }\n";

fn program(store: Arc<GraphStore>, a: &str) -> crate::scan::PreparedProgram {
    let mut builder = ProgramBuilder::new().with_graph_store(store);
    builder.add_file("a.ts", a, "ts", None);
    builder.add_file("b.ts", B_TS, "ts", None);
    builder.finish()
}

fn graph_bytes(prepared: &crate::scan::PreparedProgram) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = prepared
        .irs
        .iter()
        .map(|(name, ir)| {
            (
                name.clone(),
                bincode::serialize(ir).expect("serialize function"),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn a_second_scan_reads_the_store_and_keeps_the_program() {
    let dir = TempDir::new();
    let store = Arc::new(GraphStore::new(&dir.0));

    let cold = program(store.clone(), A_TS);
    let after_cold = store.stats();
    assert_eq!(after_cold.hits, 0);
    assert_eq!(after_cold.misses, 2, "both files lowered");
    assert_eq!(after_cold.writes, 2, "both files stored");

    let warm = program(store.clone(), A_TS);
    let after_warm = store.stats();
    assert_eq!(after_warm.hits, 2, "both files served from the store");
    assert_eq!(after_warm.misses, 2, "no new miss");
    assert_eq!(after_warm.writes, 2, "no new write");

    assert_eq!(
        graph_bytes(&cold),
        graph_bytes(&warm),
        "a warm run must build the same functions"
    );
}

#[test]
fn editing_one_file_invalidates_only_that_entry() {
    let dir = TempDir::new();
    let store = Arc::new(GraphStore::new(&dir.0));
    let _ = program(store.clone(), A_TS);

    let edited = "export function a(req: any) { return req.body.z; }\n";
    let rebuilt = program(store.clone(), edited);

    let stats = store.stats();
    assert_eq!(stats.hits, 1, "the untouched file is a hit");
    assert_eq!(stats.misses, 3, "one new miss for the edited file");
    assert_eq!(stats.writes, 3, "the edit wrote a new entry");
    assert_eq!(
        rebuilt.irs.len(),
        3,
        "the edited program still has every function"
    );
}
