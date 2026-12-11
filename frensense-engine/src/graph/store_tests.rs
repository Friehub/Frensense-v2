// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! `GraphStore` behaviour: content addressing, clean misses, atomic writes and
//! the size limit (#262).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::{GraphStore, STORE_MAGIC, STORE_SCHEMA_VERSION};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// A temporary directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let mut name = String::from("frensense-store-");
        name.push_str(label);
        name.push('-');
        name.push_str(&std::process::id().to_string());
        name.push('-');
        name.push_str(&unique.to_string());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        Self(path)
    }

    fn path(&self) -> PathBuf {
        self.0.clone()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn entries(dir: &PathBuf) -> Vec<PathBuf> {
    match fs::read_dir(dir) {
        Ok(found) => found.flatten().map(|e| e.path()).collect(),
        Err(_) => Vec::new(),
    }
}

#[test]
fn the_same_input_has_the_same_address() {
    let dir = TempDir::new("key");
    let store = GraphStore::new(dir.path());

    let first = store.key("a.ts", "ts", "const a = 1;\n", "");
    assert_eq!(first, store.key("a.ts", "ts", "const a = 1;\n", ""));
    assert_ne!(first, store.key("b.ts", "ts", "const a = 1;\n", ""));
    assert_ne!(first, store.key("a.ts", "ts", "const a = 2;\n", ""));
    assert_ne!(first, store.key("a.ts", "js", "const a = 1;\n", ""));
    // Length-prefixed fields: no concatenation collision.
    assert_ne!(
        GraphStore::new(dir.path()).key("ab", "c", "", ""),
        GraphStore::new(dir.path()).key("a", "bc", "", "")
    );
    assert_eq!(first.as_str().len(), 16);
}

#[test]
fn an_entry_round_trips() {
    let dir = TempDir::new("round-trip");
    let store = GraphStore::new(dir.path());
    let key = store.key("a.ts", "ts", "x", "");
    let payload = b"the lowered graph".to_vec();

    assert_eq!(store.get(&key), None, "nothing written yet");
    store.put(&key, &payload).expect("put");
    assert_eq!(store.get(&key), Some(payload));

    let stats = store.stats();
    assert_eq!(stats.writes, 1);
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.misses, 1);
}

#[test]
fn the_directory_appears_only_on_the_first_write() {
    let dir = TempDir::new("lazy");
    let store = GraphStore::new(dir.path());
    let key = store.key("a.ts", "ts", "x", "");

    assert_eq!(store.get(&key), None);
    assert!(!dir.path().exists(), "a read must not create the directory");
    store.put(&key, b"payload").expect("put");
    assert!(dir.path().exists());
}

#[test]
fn a_damaged_payload_is_a_clean_miss() {
    let dir = TempDir::new("corrupt");
    let store = GraphStore::new(dir.path());
    let key = store.key("a.ts", "ts", "x", "");
    store.put(&key, b"payload").expect("put");

    let path = entries(&dir.path()).pop().expect("one entry");
    let mut bytes = fs::read(&path).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&path, &bytes).expect("write");

    assert_eq!(store.get(&key), None);
    assert_eq!(store.stats().rejected, 1);
    assert!(entries(&dir.path()).is_empty(), "the bad entry is gone");
}

#[test]
fn a_truncated_entry_is_a_clean_miss() {
    let dir = TempDir::new("truncated");
    let store = GraphStore::new(dir.path());
    let key = store.key("a.ts", "ts", "x", "");
    store.put(&key, b"payload").expect("put");

    let path = entries(&dir.path()).pop().expect("one entry");
    fs::write(&path, b"FGRC").expect("truncate");
    assert_eq!(store.get(&key), None);
    assert_eq!(store.stats().rejected, 1);
}

#[test]
fn a_foreign_header_is_a_clean_miss() {
    let dir = TempDir::new("foreign");
    fs::create_dir_all(dir.path()).expect("mkdir");

    let payload = b"payload";
    let mut header = Vec::new();
    header.extend_from_slice(&STORE_MAGIC);
    header.extend_from_slice(&(STORE_SCHEMA_VERSION + 1).to_le_bytes());
    header.extend_from_slice(&0u64.to_le_bytes());
    header.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    header.extend_from_slice(&0u64.to_le_bytes());
    header.extend_from_slice(payload);

    let store = GraphStore::new(dir.path());
    let key = store.key("a.ts", "ts", "x", "");
    fs::write(dir.path().join(key.as_str()), &header).expect("write");

    assert_eq!(store.get(&key), None, "another schema is refused");
    assert_eq!(store.stats().rejected, 1);
}

#[test]
fn the_size_limit_evicts_the_oldest_entries() {
    let dir = TempDir::new("budget");
    // One entry is a 100-byte payload plus the 27-byte header.
    let store = GraphStore::with_limits(dir.path(), 300, Duration::from_secs(3600));
    let payload = [7u8; 100];
    for index in 0..3 {
        let key = store.key(&(index.to_string() + ".ts"), "ts", "x", "");
        store.put(&key, &payload).expect("put");
    }

    let total: u64 = entries(&dir.path())
        .iter()
        .map(|path| fs::metadata(path).map_or(0, |m| m.len()))
        .sum();
    assert!(total <= 300, "store stayed inside its budget: {total}");
    assert!(store.stats().evicted >= 1, "something was evicted");
    // The newest entry survives.
    let newest = store.key("2.ts", "ts", "x", "");
    assert_eq!(store.get(&newest), Some(payload.to_vec()));
}

#[test]
fn an_expired_entry_is_evicted_on_the_next_write() {
    let dir = TempDir::new("age");
    let store = GraphStore::with_limits(dir.path(), 1 << 20, Duration::from_millis(30));
    let old = store.key("old.ts", "ts", "x", "");
    store.put(&old, b"old").expect("put");
    std::thread::sleep(Duration::from_millis(60));
    let fresh = store.key("fresh.ts", "ts", "x", "");
    store.put(&fresh, b"new").expect("put");

    assert_eq!(store.get(&old), None, "the stale entry is gone");
    assert_eq!(store.get(&fresh), Some(b"new".to_vec()));
}
