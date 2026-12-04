// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Literal-keyed field access on locally populated state objects.
//!
//! A `set("a", "b", v)` / `get("a", "b")` pair on an object the function
//! already populated is a keyed read the graph can follow; a `get` on any
//! other receiver stays conservative. These helpers keep that string handling
//! out of the SVFG builder.

use crate::ir::function::*;
use rustc_hash::FxHashSet;

use super::NodeKey;

const KEYED_FIELD_SEP: char = '\u{1f}';

fn join_keyed_field(parts: &[&str]) -> String {
    let mut field = String::with_capacity(parts.iter().map(|part| part.len() + 1).sum());
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            field.push(KEYED_FIELD_SEP);
        }
        field.push_str(part);
    }
    field
}

pub(crate) fn keyed_store_field(args: &[Operand]) -> Option<String> {
    let literal = |index: usize| match args.get(index) {
        Some(Operand::StringLiteral(value)) => Some(value.as_str()),
        _ => None,
    };
    match (literal(0), literal(1)) {
        (Some(section), Some(key)) if args.len() >= 3 => Some(join_keyed_field(&[section, key])),
        (Some(key), _) if args.len() == 2 => Some(key.to_string()),
        _ => None,
    }
}

/// Whether this node is the receiver of a literal-keyed read from a locally
/// populated state object; external accessors remain conservative.
pub(crate) fn is_keyed_library_read(ir: &FunctionIR, key: &NodeKey) -> bool {
    let receiver = match key.instruction(ir) {
        Some(Instruction::CallVirtual {
            receiver: Operand::Var(receiver),
            method,
            args,
            ..
        }) if *receiver == key.var && method == "get" && keyed_load_field(args).is_some() => {
            *receiver
        }
        _ => return false,
    };
    let Some(name) = ir
        .var_metadata
        .get(&receiver)
        .and_then(|metadata| metadata.source_name.as_deref())
    else {
        return false;
    };
    keyed_store_base_names(ir).contains(name)
}

pub(crate) fn keyed_store_base_names(ir: &FunctionIR) -> FxHashSet<&str> {
    let mut names = FxHashSet::default();
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            if let Instruction::CallVirtual {
                receiver: Operand::Var(receiver),
                method,
                args,
                ..
            } = instr
                && method == "set"
                && keyed_store_field(args).is_some()
                && let Some(name) = ir
                    .var_metadata
                    .get(receiver)
                    .and_then(|metadata| metadata.source_name.as_deref())
            {
                names.insert(name);
            }
        }
    }
    names
}

pub(crate) fn keyed_load_field(args: &[Operand]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(args.len());
    for arg in args {
        match arg {
            Operand::StringLiteral(value) => parts.push(value.as_str()),
            _ => return None,
        }
    }
    Some(join_keyed_field(&parts))
}
