// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Helpers split out of `mod.rs` to keep that module readable.

use super::*;

/// Normalize a route pattern to a segment list where dynamic segments are
/// `*`: `:id`, `<int:id>`, `{id}`, `[id]`, `[...slug]`, `[[id]]`.
pub(super) fn normalize(pattern: &str) -> Vec<String> {
    let without_query = pattern.split(['?', '#']).next().unwrap_or(pattern);
    without_query
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|segment| {
            let dynamic = segment.starts_with(':')
                || segment.starts_with('<')
                || segment.starts_with('{')
                || segment.starts_with('[')
                || segment.contains('*')
                || segment == "*";
            if dynamic {
                "*".to_string()
            } else {
                segment.to_string()
            }
        })
        .collect()
}
/// Do two segment lists align, dynamic segments accepting anything?
pub(super) fn segments_align(client: &[String], route: &[String]) -> bool {
    client
        .iter()
        .zip(route)
        .all(|(c, r)| r == "*" || r == "**" || c == r)
}
/// Is this a same-origin absolute path? Absolute URLs name another service
/// and are never joined.
pub(super) fn local_path(path: &str) -> bool {
    path.starts_with('/') && !path.contains("://") && !path.contains("${")
}
/// Does one client path reach one route pattern?
///
/// Exact length first. A router mounted under a prefix the scan cannot see
/// (`app.include_router(users, prefix="/api/v1")`, `app.use("/api", r)`)
/// serves `/api/v1/users/1` from a `/users/{id}` pattern, so the request also
/// matches when the pattern is a *tail* of it - but only for patterns that
/// carry at least one literal segment, because a catch-all like `/{id}` would
/// otherwise accept every path in the program.
pub(super) fn path_matches(client: &[String], route: &[String]) -> bool {
    if client.len() == route.len() {
        return segments_align(client, route);
    }
    let mounted = client.len() > route.len() && route.iter().any(|s| s != "*" && s != "**");
    mounted && segments_align(&client[client.len() - route.len()..], route)
}
/// The HTTP method a registration call names, or `ANY` when the call is a
/// catch-all (`app.route`, `r.Handle`, `mux.HandleFunc`).
pub(super) fn method_of(callee: &str) -> &'static str {
    let lower = callee.to_ascii_lowercase();
    if lower.ends_with("get") {
        "GET"
    } else if lower.ends_with("post") {
        "POST"
    } else if lower.ends_with("put") {
        "PUT"
    } else if lower.ends_with("patch") {
        "PATCH"
    } else if lower.ends_with("delete") || lower.ends_with("del") {
        "DELETE"
    } else {
        "ANY"
    }
}
/// Every method a route answers, given its registration.
pub(super) fn methods_agree(client: &str, route: &str) -> bool {
    route == "ANY" || client == "ANY" || client == route
}
/// The arguments of a call instruction.
pub(super) fn call_args(ins: &Instruction) -> Option<&[Operand]> {
    match ins {
        Instruction::CallStatic { args, .. }
        | Instruction::CallVirtual { args, .. }
        | Instruction::CallPointer { args, .. } => Some(args),
        _ => None,
    }
}
/// Is this callee an HTTP client from the pack's vocabulary?
pub(super) fn is_client_call(callee: &str, facts: &FactTable) -> bool {
    facts.http_clients.iter().any(|entry| {
        if entry.contains('.') || entry.contains("::") {
            callee == entry
                || callee.ends_with(&format!(".{entry}"))
                || callee.ends_with(&format!("::{entry}"))
        } else {
            callee == entry || last_segment(callee) == entry
        }
    })
}
/// Strip the quotes IR string literals keep.
pub(super) fn unquote(text: &str) -> &str {
    text.trim_start_matches(['"', '\'', '`'])
        .trim_end_matches(['"', '\'', '`'])
}
/// The instruction that defines `var`, if this function defines it.
pub(super) fn definition(ir: &FunctionIR, var: VarId) -> Option<&Instruction> {
    for block in ir.blocks.values() {
        for ins in &block.instructions {
            let dest = match ins {
                Instruction::Assign { dest, .. } => *dest,
                Instruction::BinaryOp { dest, .. } => *dest,
                _ => continue,
            };
            if dest == var {
                return Some(ins);
            }
        }
    }
    None
}
/// Flatten one operand into path pieces, following assignments and `concat`
/// chains. Returns `false` when the value cannot be reconstructed at all.
pub(super) fn flatten(
    ir: &FunctionIR,
    operand: &Operand,
    out: &mut Vec<Piece>,
    depth: u32,
) -> bool {
    // Concatenations nest once per interpolated part; the bound only guards
    // against a malformed SSA cycle nothing else in the engine has produced.
    if depth > 16 {
        return false;
    }
    match operand {
        Operand::StringLiteral(text) => {
            out.push(Piece::Text(unquote(text).to_string()));
            true
        }
        Operand::Var(var) => match definition(ir, *var) {
            Some(Instruction::Assign { src, .. }) => flatten(ir, src, out, depth + 1),
            Some(Instruction::BinaryOp { op, lhs, rhs, .. }) if op == "concat" => {
                flatten(ir, lhs, out, depth + 1) && flatten(ir, rhs, out, depth + 1)
            }
            Some(_) => {
                out.push(Piece::Open);
                true
            }
            None => {
                out.push(Piece::Open);
                true
            }
        },
        _ => {
            out.push(Piece::Open);
            true
        }
    }
}
/// Resolve a path expression into a pattern: the fixed text joined, each
/// dynamic part a `*` segment.
///
/// `None` when the expression does not start with a fixed absolute path - an
/// absolute URL names another origin, a value that starts dynamic names no
/// origin at all.
pub(super) fn path_pattern(ir: &FunctionIR, operand: &Operand) -> Option<String> {
    let mut pieces = Vec::new();
    flatten(ir, operand, &mut pieces, 0);
    let first = match pieces.first() {
        Some(Piece::Text(text)) => text,
        _ => return None,
    };
    if !first.starts_with('/') {
        return None;
    }
    let mut pattern = String::new();
    let mut dynamic = false;
    for piece in pieces {
        match piece {
            Piece::Text(text) => pattern.push_str(&text),
            Piece::Open => {
                dynamic = true;
                pattern.push('*');
            }
        }
    }
    if !dynamic && !local_path(&pattern) {
        return None;
    }
    Some(pattern)
}
/// 1-based line and column of a byte offset.
pub(super) fn position(source: &str, offset: usize) -> (u32, u32) {
    let end = offset.min(source.len());
    let prefix = &source[..end];
    let line = prefix.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
    let column = prefix
        .rsplit('\n')
        .next()
        .map(|l| l.chars().count())
        .unwrap_or(0) as u32
        + 1;
    (line, column)
}
