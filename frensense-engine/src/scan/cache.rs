// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The lowering cache a [`ProgramBuilder`](super::ProgramBuilder) can use
//! (#262).
//!
//! A scan that repeats over the same tree pays lowering for every file again.
//! With a store attached, a file whose content, path, engine identity and
//! knowledge identity did not change is read from the store instead of
//! lowered, and a changed file writes a new entry. Everything after lowering
//! (SSA, points-to, the interprocedural graph, the taint walk) still runs, so a
//! warm scan and a cold scan see exactly the same graph.

use std::sync::Arc;

use crate::analysis::taint::facts::FactTable;
use crate::graph::store::{GraphStore, StoreStats};

use super::ProgramBuilder;
use super::lowering::{IsolatedLowering, lower_isolated};

impl<'a> ProgramBuilder<'a> {
    /// Read and write lowered files through `store`.
    ///
    /// Off unless called. The store never changes a result: a hit is the same
    /// bytes an earlier lowering produced for the same input, and every miss
    /// or damaged entry falls back to lowering.
    #[must_use]
    pub fn with_graph_store(mut self, store: Arc<GraphStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Name the knowledge this lowering runs under, so a change to it starts a
    /// fresh set of cache keys.
    ///
    /// Pass the identity of the fact tables in play, for example
    /// `frensense_bundler::format::default_pack_blake3_hex()` plus a hash of
    /// every consumer bundle. Without it, a scan that supplies a fact table is
    /// not cached at all: facts change how a file lowers (which calls are route
    /// registrations), so an unnamed fact table cannot be trusted to reuse an
    /// entry.
    #[must_use]
    pub fn with_cache_context(mut self, context: impl Into<String>) -> Self {
        self.cache_context = Some(context.into());
        self
    }

    /// Cache counters accumulated so far, when a store is attached.
    #[must_use]
    pub fn graph_store_stats(&self) -> Option<StoreStats> {
        self.store.as_ref().map(|store| store.stats())
    }

    /// Lower one file, through the store when the input allows it.
    pub(super) fn lower_with_cache(
        &self,
        path: &str,
        source: &str,
        ext: &str,
        facts: Option<&FactTable>,
        companion: Option<(&str, &[frensense_lang::spec::TemplateBinding])>,
    ) -> Result<IsolatedLowering, String> {
        let Some(store) = self.store.as_ref() else {
            return lower_isolated(path, source, ext, facts, companion);
        };
        // A companion template adds a second source, and a fact table without a
        // name cannot be compared with the one an entry was built under.
        let context = match (self.cache_context.as_deref(), facts.is_some()) {
            (Some(context), _) => context,
            (None, false) => "",
            (None, true) => return lower_isolated(path, source, ext, facts, companion),
        };
        if companion.is_some() {
            return lower_isolated(path, source, ext, facts, companion);
        }
        let key = store.key(path, ext, source, context);
        if let Some(bytes) = store.get(&key)
            && let Ok(hit) = bincode::deserialize::<IsolatedLowering>(&bytes)
        {
            return Ok(hit);
        }
        let lowered = lower_isolated(path, source, ext, facts, companion);
        if let Ok(value) = &lowered
            && let Ok(bytes) = bincode::serialize(value)
        {
            let _ = store.put(&key, &bytes);
        }
        lowered
    }
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod cache_tests;
