// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub. All rights reserved.
// Commercial use requires a separate license: https://friehub.com/licensing

//! Call-graph construction and dispatch resolution
//!
//! `ProgramSvfg::discover_bindings` resolves callees by
//! **exact string match** against a flat function-name index. That breaks on
//! the three constructs real code is made of:
//!
//! 1. **Aliased callees**, `const h = helper; h(x)`, re-exports. The call
//!    site says `h`, the function is named `helper`.
//! 2. **Method calls**, `db.query(...)` lowers to `CallVirtual { method:
//!    "query", receiver }`. The callee is `query` *on the receiver's class*,
//!    `query` alone matches every class in the program.
//! 3. **Higher-order calls**, `CallPointer { func_ptr: Var(v) }` where `v`
//!    holds a function reference or a callback parameter
//!    (`router.get(path, handler)` lowers the handler reference to a Var).
//!
//! This module resolves all three into `CallTarget`s per call site, using
//! only information in the lowered IRs:
//!
//! * **Alias chains**, SSA `Assign` chains over function-reference Vars.
//! * **Class method tables**, `Allocate { kind: ClassInstance(class) }` ties
//!   a receiver Var to its class; `this`-receivers resolve through the
//!   enclosing method's qualified name (`Class.method`).
//! * **Callback (higher-order) edges**, two-step Andersen-style treatment at
//!   function granularity: (a) find parameters that are *called* anywhere,
//!   (b) for each call site passing a function reference into such a
//!   parameter slot, add an edge caller → referenced function.
//!
//! Unresolved sites stay unresolved: the interprocedural layer keeps its
//! sound conservative pass-through edges for them. Resolution only ever adds
//! precision, it never removes the sound fallback.
//!
//! ## Determinism
//!
//! All iterations run over sorted keys; candidate lists are sorted+deduped.
//! The graph is byte-stable across runs (the corpus store hashes it).

use rustc_hash::FxHashMap;

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

/// A resolved callee. One call site may resolve to several targets (dynamic
/// dispatch, callbacks); the interprocedural layer installs cross edges for
/// every target, sound (any target may run) and precise enough for taint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum CallTarget {
    /// A function in the analysed program, by its program-level key.
    Function(String),
    /// `Class.method` dispatch on a receiver of known class.
    Method {
        /// Class of the receiver.
        class: String,
        /// Method name.
        method: String,
    },
}

impl CallTarget {
    /// The program-function key this target resolves to, if internal.
    /// Method targets resolve under the `Class.method` key convention (see
    /// [`method_key`]).
    pub(crate) fn internal_key(&self) -> Option<String> {
        match self {
            CallTarget::Function(n) => Some(n.clone()),
            CallTarget::Method { class, method } => Some(method_key(class, method)),
        }
    }
}

/// Program-index key for a method implementation. The project lowering
/// registers methods qualified as `Class.method`; bare-named duplicates are
/// matched by the caller (interprocedural layer) as a fallback.
pub(crate) fn method_key(class: &str, method: &str) -> String {
    format!("{class}.{method}")
}

// ---------------------------------------------------------------------------
// The graph
// ---------------------------------------------------------------------------

/// Resolved call graph: per-call-site targets plus program-level edges.
#[derive(Debug, Default)]
pub(crate) struct CallGraph {
    /// Program functions, sorted (the IR map's keys).
    pub functions: Vec<String>,
    /// `(caller_fn, (block, instr_idx)) → resolved targets` for every call
    /// instruction encountered. Sites whose *only* target is external are
    /// recorded in [`CallGraph::unresolved`] instead.
    pub sites: FxHashMap<(String, (usize, usize)), Vec<CallTarget>>,
    /// Internal edges: caller → sorted callee keys.
    pub edges: FxHashMap<String, Vec<String>>,
    /// Reverse internal edges: callee → sorted callers.
    pub reverse_edges: FxHashMap<String, Vec<String>>,
    /// Sites with no internal target, mapped to their best-known external
    /// name (for the fact layer and diagnostics).
    pub unresolved: FxHashMap<(String, (usize, usize)), String>,
}

mod builder;
mod callback_edges;
mod element_calls;
mod events;
mod facts;
mod namespace;
mod query;
mod receiver;
mod receiver_chain;
pub(crate) use builder::CallGraphBuilder;

#[cfg(test)]
/// Assertions lifted from the doc examples of items that are now
/// crate-private; a doctest cannot see them.
mod doc_examples {
    #[test]
    fn doc_example_method_key() {
        use crate::graph::callgraph::{CallTarget, method_key};

        assert_eq!(method_key("User", "save"), "User.save");
        let t = CallTarget::Method {
            class: "User".into(),
            method: "save".into(),
        };
        assert_eq!(t.internal_key().as_deref(), Some("User.save"));
    }
}
