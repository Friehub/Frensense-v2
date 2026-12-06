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
//! The join runs in two phases, because one program is never the whole
//! project: the CLI splits a tree into per-language groups and scans each
//! separately, so a PCI in one group would never see the React component in
//! another. Lowering therefore *collects* into [`Evidence`] - the routes a
//! group serves and the requests it makes - and [`join`] runs once over the
//! merged evidence of every group. A single-program caller (`scan`, the
//! probes, MCP/LSP) uses the same pair directly.
//!
//! The two tables it builds are:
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
//! every method). The rule is `Hygiene` tier and silent when nothing serves
//! requests at all: a frontend-only scan has nothing to join against, and
//! claiming otherwise would report every request in it.

use rustc_hash::FxHashMap;

use crate::analysis::taint::facts::FactTable;
use crate::checks::{last_segment, CheckerFinding};
use crate::ir::function::{FunctionIR, Instruction, Operand, VarId};

/// Rule id: a client request no scanned handler serves.
pub(crate) const UNMATCHED: &str = "http_boundary_unmatched_route";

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

/// Do two segment lists align, dynamic segments accepting anything?
fn segments_align(client: &[String], route: &[String]) -> bool {
    client
        .iter()
        .zip(route)
        .all(|(c, r)| r == "*" || r == "**" || c == r)
}

/// Does one client path reach one route pattern?
///
/// Exact length first. A router mounted under a prefix the scan cannot see
/// (`app.include_router(users, prefix="/api/v1")`, `app.use("/api", r)`)
/// serves `/api/v1/users/1` from a `/users/{id}` pattern, so the request also
/// matches when the pattern is a *tail* of it - but only for patterns that
/// carry at least one literal segment, because a catch-all like `/{id}` would
/// otherwise accept every path in the program.
fn path_matches(client: &[String], route: &[String]) -> bool {
    if client.len() == route.len() {
        return segments_align(client, route);
    }
    let mounted = client.len() > route.len() && route.iter().any(|s| s != "*" && s != "**");
    mounted && segments_align(&client[client.len() - route.len()..], route)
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

/// One client call that names a local path, with where it sits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method the call implies, `ANY` when it names none.
    pub method: String,
    /// The path as written (`/api/users/1`).
    pub path: String,
    /// Function containing the call.
    pub function: String,
    /// File containing the call, when the function has one.
    pub file: String,
    /// 1-based line of the call (0 when no span was recorded).
    pub line: u32,
    /// 1-based column of the call.
    pub column: u32,
    /// Byte range of the call in its file, when known.
    pub span: Option<(usize, usize)>,
}

/// What one program contributes to the join: what it serves, what it asks
/// for. Merged across programs before [`join`] runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Evidence {
    /// Routes served, as `"METHOD /pattern"`.
    pub served: Vec<String>,
    /// Client calls naming a local path.
    pub requests: Vec<HttpRequest>,
}

impl Evidence {
    /// Fold another program's contribution in, dropping exact duplicates.
    pub fn merge(&mut self, other: Evidence) {
        for route in other.served {
            if !self.served.contains(&route) {
                self.served.push(route);
            }
        }
        for request in other.requests {
            if !self.requests.contains(&request) {
                self.requests.push(request);
            }
        }
    }

    /// Does this evidence describe anything at all?
    pub fn is_empty(&self) -> bool {
        self.served.is_empty() && self.requests.is_empty()
    }
}

/// 1-based line and column of a byte offset.
fn position(source: &str, offset: usize) -> (u32, u32) {
    let end = offset.min(source.len());
    let prefix = &source[..end];
    let line = prefix.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
    let column = prefix.rsplit('\n').next().map(|l| l.chars().count()).unwrap_or(0) as u32 + 1;
    (line, column)
}

/// Collect one program's contribution: the routes its handlers serve and the
/// local paths its client calls name.
///
/// `fn_file` and `file_source` are the scan's own maps, used only to pin a
/// request to a line so the finding can be reported like any other.
pub fn collect(
    irs: &[&FunctionIR],
    facts: &FactTable,
    fn_file: &FxHashMap<String, String>,
    file_source: &FxHashMap<String, String>,
) -> Evidence {
    let mut evidence = Evidence::default();
    for ir in irs {
        for route in &ir.route_paths {
            if !evidence.served.contains(route) {
                evidence.served.push(route.clone());
            }
        }
    }
    if facts.http_clients.is_empty() {
        return evidence;
    }
    for ir in irs {
        let receivers = receiver_names(ir);
        let file = fn_file.get(&ir.name).cloned().unwrap_or_default();
        let source = file_source.get(&file).map(String::as_str).unwrap_or("");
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
                            match receivers.get(v).cloned().or_else(|| {
                                ir.var_metadata.get(v).and_then(|m| m.source_name.clone())
                            }) {
                                Some(name) => format!("{name}.{method}"),
                                None => method.clone(),
                            }
                        }
                        _ => method.clone(),
                    },
                    Instruction::CallPointer { .. } => continue,
                    _ => continue,
                };
                if !is_client_call(&callee, facts) && !is_client_call(last_segment(&callee), facts)
                {
                    continue;
                }
                let Some(path) = literal_path(ins) else {
                    continue;
                };
                let span = ir.instr_span(ins);
                let (line, column) = match span {
                    Some((start, _)) => position(source, start),
                    None => (0, 0),
                };
                let request = HttpRequest {
                    method: method_of(&callee).to_string(),
                    path,
                    function: ir.name.clone(),
                    file: file.clone(),
                    line,
                    column,
                    span,
                };
                if !evidence.requests.contains(&request) {
                    evidence.requests.push(request);
                }
            }
        }
    }
    evidence
}

/// Join merged evidence: which requests reach no served route?
///
/// Silent when no program in the set serves anything - there is nothing to
/// join against, and a frontend-only tree is not a contract violation.
pub fn join(evidence: &Evidence) -> Vec<crate::scan::LocatedChecker> {
    if evidence.served.is_empty() {
        return Vec::new();
    }
    let served: Vec<(String, Vec<String>)> = evidence
        .served
        .iter()
        .map(|route| {
            let (method, pattern) = route
                .split_once(' ')
                .map(|(m, p)| (m.to_string(), p.to_string()))
                .unwrap_or_else(|| ("ANY".to_string(), route.clone()));
            (method, normalize(&pattern))
        })
        .collect();

    let mut out = Vec::new();
    for request in &evidence.requests {
        let asked = normalize(&request.path);
        let reached = served.iter().any(|(method, route)| {
            path_matches(&asked, route) && methods_agree(&request.method, method)
        });
        if reached {
            continue;
        }
        let end_line = request.line.max(1);
        out.push(crate::scan::LocatedChecker {
            finding: CheckerFinding {
                function: request.function.clone(),
                rule: UNMATCHED.to_string(),
                message: if request.method == "ANY" {
                    format!(
                        "a client call requests `{}`, which no route in the scanned project \
                         serves: the client and the server disagree on the contract.",
                        request.path
                    )
                } else {
                    format!(
                        "`{} {}` reaches no route in the scanned project: the client and \
                         the server disagree on the contract.",
                        request.method, request.path
                    )
                },
                params: Vec::new(),
                span: request.span,
                severity: "warning".to_string(),
                provenance: crate::analysis::taint::facts::Provenance::Spec,
            },
            file: request.file.clone(),
            line: request.line,
            column: request.column,
            end_line,
        });
    }
    out
}
