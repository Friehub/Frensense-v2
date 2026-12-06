// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The cross-runtime route join.
//!
//! Taint analysis treats each language on its own. Nothing relates the URL a
//! client builds (`fetch("/api/users/" + id)` in a browser bundle) to the
//! route a server serves (`@app.route("/api/users/<int:id>")` in the Python
//! service that answers it) - yet that contract is the boundary the two
//! runtimes share, and it is where a whole class of operational failures
//! lives: a client calling a path the server renamed, a method the route does
//! not allow, a segment the router never declares.
//!
//! This check builds both tables from the scanned program and reports the
//! client calls that reach no handler:
//!
//! * **server**: every handler IR's `route_paths` - the method and pattern
//!   recorded at lowering from the registration call (Express, Fastify,
//!   NestJS, Flask, FastAPI, gin, echo, chi, fiber, net/http) or from the
//!   route file's own path (Next.js);
//! * **client**: calls whose callee is in `FactTable::http_clients` with a
//!   literal path (`fetch("/api/users")`, `axios.get("/api/users")`,
//!   `requests.post("/api/users")`, `http.Get("/api/users")`).
//!
//! A call matches a route when their segment counts agree, every literal
//! segment equals the route's segment, the route's dynamic segments accept
//! anything, and the methods agree (a `route`-style registration accepts
//! every method). The rule is `Hygiene` tier and silent when the scan
//! registers no route at all: a frontend-only scan has nothing to join
//! against, and claiming otherwise would report every request in it.

use rustc_hash::{FxHashMap, FxHashSet};

use crate::analysis::taint::facts::FactTable;
use crate::checks::{last_segment, CheckerFinding};
use crate::ir::function::{FunctionIR, Instruction, Operand, VarId};

/// Rule id: a client request no scanned handler serves.
pub(crate) const UNMATCHED: &str = "http_boundary_unmatched_route";

/// Every route the scanned program serves: `(method, normalized pattern)`.
type RouteTable = FxHashSet<(String, String)>;

/// Normalize a route pattern to a segment list where dynamic segments are
/// `*`: `:id`, `<int:id>`, `{id}`, `[id]`, `[...slug]`, `[[id]]`.
fn normalize(pattern: &str) -> Vec<String> {
    let without_query = pattern.split(['?', '#']).next().unwrap_or(pattern);
    without_query
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|segment| {
            let dynamic = segment.starts_with(':')
                || segment.starts_with('<')
                || segment.starts_with('{')
                || segment.starts_with('[')
                || segment == "*";
            if dynamic {
                "*".to_string()
            } else {
                segment.to_string()
            }
        })
        .collect()
}

/// Does one client path reach one route pattern?
fn path_matches(client: &[String], route: &[String]) -> bool {
    client.len() == route.len()
        && client
            .iter()
            .zip(route)
            .all(|(c, r)| r == "*" || c == r || r == "**")
}

/// The HTTP method a registration call names, or `ANY` when the call is a
/// catch-all (`app.route`, `r.Handle`, `mux.HandleFunc`).
fn method_of(callee: &str) -> &'static str {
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
fn methods_agree(client: &str, route: &str) -> bool {
    route == "ANY" || client == "ANY" || client == route
}

/// Is this callee an HTTP client from the pack's vocabulary?
fn is_client_call(callee: &str, facts: &FactTable) -> bool {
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

/// The quoted path a call carries, if the argument is one that addresses a
/// local route. Absolute URLs name another origin and are not joined.
fn literal_path(ins: &Instruction) -> Option<String> {
    let args = match ins {
        Instruction::CallStatic { args, .. }
        | Instruction::CallVirtual { args, .. }
        | Instruction::CallPointer { args, .. } => args,
        _ => return None,
    };
    for arg in args {
        let Operand::StringLiteral(text) = arg else {
            continue;
        };
        // IR string literals keep their quotes.
        let cleaned = text
            .trim_start_matches(['"', '\'', '`'])
            .trim_end_matches(['"', '\'', '`']);
        if cleaned.contains("://") || cleaned.contains("${") || !cleaned.starts_with('/') {
            return None;
        }
        return Some(cleaned.to_string());
    }
    None
}

/// Receiver names, so a method call can be compared against a dotted
/// vocabulary entry (`axios.get`).
fn receiver_names(ir: &FunctionIR) -> FxHashMap<VarId, String> {
    let mut names: FxHashMap<VarId, String> = FxHashMap::default();
    for var in &ir.parameters {
        if let Some(meta) = ir.var_metadata.get(var)
            && let Some(name) = &meta.source_name
        {
            names.insert(*var, name.clone());
        }
    }
    for block in ir.blocks.values() {
        for ins in &block.instructions {
            if let Instruction::LoadGlobal { dest, name, .. } = ins {
                names.insert(*dest, name.clone());
            }
        }
    }
    names
}

/// Run the cross-runtime route join over the scanned program.
pub(crate) fn check(irs: &[&FunctionIR], facts: &FactTable) -> Vec<CheckerFinding> {
    if facts.http_clients.is_empty() {
        return Vec::new();
    }
    // Server side: what does this program answer?
    let mut routes: RouteTable = FxHashSet::default();
    for ir in irs {
        for route in &ir.route_paths {
            let (method, pattern) = route.split_once(' ').unwrap_or(("ANY", route.as_str()));
            routes.insert((method.to_string(), pattern.to_string()));
        }
    }
    if routes.is_empty() {
        // Nothing serves requests here: a frontend-only scan has no join.
        return Vec::new();
    }
    let served: Vec<(String, Vec<String>)> = routes
        .iter()
        .map(|(method, pattern)| (method.clone(), normalize(pattern)))
        .collect();

    // Client side: what does it ask for?
    let mut out = Vec::new();
    for ir in irs {
        let receivers = receiver_names(ir);
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let callee = match ins {
                    Instruction::CallStatic { func, .. } => func.clone(),
                    Instruction::CallVirtual {
                        method, receiver, ..
                    } => match receiver {
                        Operand::Var(v) => {
                            // The receiver's declared name is what the pack
                            // keys a dotted entry by (`axios.post`).
                            match receivers
                                .get(v)
                                .cloned()
                                .or_else(|| ir.var_metadata.get(v).and_then(|m| m.source_name.clone()))
                            {
                                Some(name) => format!("{name}.{method}"),
                                None => method.clone(),
                            }
                        }
                        _ => method.clone(),
                    },
                    Instruction::CallPointer { .. } => continue,
                    _ => continue,
                };
                if !is_client_call(&callee, facts) && !is_client_call(last_segment(&callee), facts) {
                    continue;
                }
                let Some(path) = literal_path(ins) else {
                    continue;
                };
                let asked = normalize(&path);
                let asked_method = method_of(&callee);
                let reached = served.iter().any(|(method, route)| {
                    path_matches(&asked, route) && methods_agree(asked_method, method)
                });
                if reached {
                    continue;
                }
                out.push(CheckerFinding {
                    function: ir.name.clone(),
                    rule: UNMATCHED.to_string(),
                    message: format!(
                        "`{callee}` requests `{path}`, which no route in the scanned program \
                         serves: the client and the server disagree on the contract."
                    ),
                    params: Vec::new(),
                    span: ir.instr_span(ins),
                    severity: "low".to_string(),
                    provenance: crate::analysis::taint::facts::Provenance::Spec,
                });
            }
        }
    }
    out
}
