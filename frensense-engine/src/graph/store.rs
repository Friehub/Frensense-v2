// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Content-addressed graph store (#262, task 4.5).
//!
//! Repeated scans pay lowering once per file even when nothing changed. This
//! store keeps the bytes a lowering produced, keyed by the file's content and
//! the engine's identity, in a directory the caller chooses:
//!
//! * **Content-addressed.** The key is a hash of the file path, extension,
//!   source text, the engine version and [`IR_FINGERPRINT`](crate::graph::svfg::artifact::IR_FINGERPRINT). A changed byte
//!   changes the key, so an edited file can never read the old entry.
//! * **One file, one entry.** `put` writes a temporary file and renames it, so
//!   a reader never sees a partial entry, and two writers cannot interleave.
//! * **A clean miss.** A missing, truncated, foreign or corrupt entry returns
//!   `None` and is deleted. A damaged cache costs a rebuild, never a wrong
//!   result.
//! * **Bounded.** Every `put` evicts entries by age and size, in a
//!   deterministic order (oldest modification time first, then path).
//!
//! The store keeps bytes only: it does not know what a graph is. The caller
//! decides the payload and its schema; the header pins the engine identity so
//! an entry from another build is refused rather than decoded.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use crate::graph::svfg::artifact::IR_FINGERPRINT;

/// Magic header of one store entry.
pub const STORE_MAGIC: [u8; 5] = *b"FGRC\0";

/// Wire schema of one store entry.
pub const STORE_SCHEMA_VERSION: u16 = 1;

/// Default byte budget of one store: 256 MiB.
pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Default age budget of one store: 7 days.
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Content address of one lowered input.
///
/// Two runs over the same path, extension and source text with the same engine
/// build produce the same key. The type is opaque on purpose: callers pass it
/// back to [`GraphStore::get`] and [`GraphStore::put`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StoreKey(String);

impl StoreKey {
    /// The key as its file-name form, a 16-digit lowercase hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StoreKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What a store has done, for telemetry.
///
/// Counters are monotonic for the life of the [`GraphStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreStats {
    /// Entries served.
    pub hits: u64,
    /// Lookups with no usable entry.
    pub misses: u64,
    /// Entries written.
    pub writes: u64,
    /// Entries found and refused (bad magic, schema, fingerprint, length or
    /// checksum). Each one was deleted.
    pub rejected: u64,
    /// Entries removed to stay inside the limits.
    pub evicted: u64,
    /// Payload bytes read from accepted entries.
    pub bytes_read: u64,
    /// Payload bytes written.
    pub bytes_written: u64,
}

/// A content-addressed directory of graph bytes.
///
/// Off unless a caller constructs one: building a store never runs on the
/// default scan path, and no method writes outside [`GraphStore::root`].
#[derive(Debug)]
pub struct GraphStore {
    root: PathBuf,
    max_bytes: u64,
    max_age: Duration,
    hits: AtomicU64,
    misses: AtomicU64,
    writes: AtomicU64,
    rejected: AtomicU64,
    evicted: AtomicU64,
    bytes_read: AtomicU64,
    bytes_written: AtomicU64,
}

impl GraphStore {
    /// A store at `root` with the default limits.
    ///
    /// The directory is created on the first [`put`](Self::put), not here, so
    /// a scan that never writes leaves the filesystem untouched.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_limits(root, DEFAULT_MAX_BYTES, DEFAULT_MAX_AGE)
    }

    /// A store at `root` with explicit limits.
    #[must_use]
    pub fn with_limits(root: impl Into<PathBuf>, max_bytes: u64, max_age: Duration) -> Self {
        Self {
            root: root.into(),
            max_bytes,
            max_age,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
        }
    }

    /// Directory the store reads and writes.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Content address of one lowering input.
    ///
    /// `IR_FINGERPRINT` covers the IR shape, and [`VERSION`](crate::VERSION)
    /// covers the lowering code: a release that changes how a file lowers
    /// starts a fresh set of keys. `context` names the knowledge the lowering
    /// ran under (a pack or bundle identity), because facts change how a file
    /// lowers. Fields are length-prefixed, so `"ab" + "c"` and `"a" + "bc"`
    /// cannot collide.
    #[must_use]
    pub fn key(&self, path: &str, ext: &str, source: &str, context: &str) -> StoreKey {
        let mut hash = FNV_OFFSET;
        for field in [
            crate::VERSION.as_bytes(),
            &IR_FINGERPRINT.to_le_bytes(),
            path.as_bytes(),
            ext.as_bytes(),
            source.as_bytes(),
            context.as_bytes(),
        ] {
            hash = fnv1a(hash, &(field.len() as u64).to_le_bytes());
            hash = fnv1a(hash, field);
        }
        let mut hex = String::with_capacity(16);
        let _ = write!(hex, "{hash:016x}");
        StoreKey(hex)
    }

    /// Read the payload of `key`, or `None` for a clean miss.
    ///
    /// A clean miss covers: no entry, an unreadable file, a foreign header, a
    /// different engine identity, a length that does not match, and a payload
    /// whose checksum does not match. A refused entry is deleted.
    #[must_use]
    pub fn get(&self, key: &StoreKey) -> Option<Vec<u8>> {
        let path = self.entry_path(key);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                if error.kind() != io::ErrorKind::NotFound {
                    // Unreadable is a miss, and the entry is untrustworthy.
                    self.refuse(&path);
                }
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        match decode_entry(&bytes) {
            Some(payload) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                self.bytes_read
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                Some(payload.to_vec())
            }
            None => {
                self.refuse(&path);
                None
            }
        }
    }

    /// Write `payload` under `key`, atomically, then apply the limits.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the directory or the temporary file cannot be
    /// created, or when the rename fails. A failed write leaves no partial
    /// entry behind.
    pub fn put(&self, key: &StoreKey, payload: &[u8]) -> io::Result<()> {
        fs::create_dir_all(&self.root)?;
        let entry = encode_entry(payload);
        let mut name = String::from(key.as_str());
        name.push_str(".tmp-");
        name.push_str(&std::process::id().to_string());
        let temporary = self.root.join(name);
        fs::write(&temporary, &entry)?;
        let target = self.entry_path(key);
        if let Err(error) = fs::rename(&temporary, &target) {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.bytes_written
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        self.enforce_limits();
        Ok(())
    }

    /// Current counters.
    #[must_use]
    pub fn stats(&self) -> StoreStats {
        StoreStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            writes: self.writes.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            evicted: self.evicted.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
        }
    }

    fn entry_path(&self, key: &StoreKey) -> PathBuf {
        self.root.join(key.as_str())
    }

    fn refuse(&self, path: &Path) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        let _ = fs::remove_file(path);
    }

    /// Drop entries until the directory is inside both limits.
    ///
    /// Order: oldest modification time first, then path, so two runs over the
    /// same directory evict the same entries.
    fn enforce_limits(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        let mut found: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((path, metadata.len(), modified));
        }
        let mut total: u64 = found.iter().map(|(_, size, _)| *size).sum();
        found.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
        for (path, size, modified) in found {
            // `elapsed` is the entry's age; an entry stamped in the future is
            // fresh, not expired.
            let expired = modified.elapsed().is_ok_and(|age| age > self.max_age);
            if (total > self.max_bytes || expired) && fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(size);
                self.evicted.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Header bytes of one entry, before the payload.
/// Magic, schema, fingerprint, payload length, payload checksum.
const HEADER_LEN: usize = STORE_MAGIC.len() + 2 + 8 + 4 + 8;

fn encode_entry(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&STORE_MAGIC);
    out.extend_from_slice(&STORE_SCHEMA_VERSION.to_le_bytes());
    out.extend_from_slice(&IR_FINGERPRINT.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&fnv1a(FNV_OFFSET, payload).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_entry(bytes: &[u8]) -> Option<&[u8]> {
    let header = bytes.get(..HEADER_LEN)?;
    if header.get(..STORE_MAGIC.len())? != STORE_MAGIC {
        return None;
    }
    let version = u16::from_le_bytes(header.get(5..7)?.try_into().ok()?);
    if version != STORE_SCHEMA_VERSION {
        return None;
    }
    let fingerprint = u64::from_le_bytes(header.get(7..15)?.try_into().ok()?);
    if fingerprint != IR_FINGERPRINT {
        return None;
    }
    let length = u32::from_le_bytes(header.get(15..19)?.try_into().ok()?) as usize;
    let checksum = u64::from_le_bytes(header.get(19..27)?.try_into().ok()?);
    let payload = bytes.get(HEADER_LEN..)?;
    if payload.len() != length || fnv1a(FNV_OFFSET, payload) != checksum {
        return None;
    }
    Some(payload)
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
