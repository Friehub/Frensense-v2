// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! [`VarMetadata`]: where a variable came from in the source.

/// Metadata mapping a VarId back to its original source code context.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
pub struct VarMetadata {
    /// Name of the variable as written in the source, when it has one. `None` for compiler temporaries.
    pub source_name: Option<String>,
    /// Declared or inferred type name from the source, when the language provides one.
    pub type_name: Option<String>,
    /// Byte range `(start, end)` of the defining source text, used to map findings back to source.
    #[cfg_attr(feature = "serialize", serde(with = "crate::ir::wire::opt_span"))]
    pub byte_range: Option<(usize, usize)>,
    /// Flags if this VarId represents a hidden Memory State rather than a real code variable
    pub is_memory_state: bool,
    /// For a var produced by an object-literal composite: the keys whose
    /// values were merged into it (e.g. `["where", "message"]`). Sinks use
    /// this to classify the *shape* of the tainted argument (IDOR-style
    /// object payload vs raw injection string).
    pub object_keys: Vec<String>,
    /// Bound by a declaration visited while lowering this function's body
    /// (`char *p;`, `let x;`, `x = v` in Python, destructuring patterns) -
    /// provably function-scoped. Vars created at first *expression* use are
    /// left `false`: those are file/module/header globals (or undeclared
    /// names), whose values are initialized elsewhere. Uninitialized-free
    /// analysis fires only on `declared` vars.
    #[cfg_attr(feature = "serialize", serde(default))]
    pub declared: bool,
}
