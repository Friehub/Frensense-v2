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
//!   path expression (`fetch("/api/users")`, `axios.get("/api/users/" + id)`,
//!   `requests.post(f"/api/users/{id}")`, `http.Get("/api/users")`), plus
//!   calls that hand the path to a client as an options field
//!   (`client.post({ url: "/api/users" })`, the shape every generated OpenAPI
//!   SDK uses) whether or not the callee is in the vocabulary - the explicit
//!   `url`/`uri` key is itself the evidence.
//!
//! A path expression is resolved through the value's defining instructions, so
//! a concatenated or interpolated path is joined as a *pattern*: each
//! interpolated part becomes a wildcard segment. `\`/api/users/${id}\`` is
//! therefore the same request as `/api/users/1` for a `:id` route - the client
//! built a URL, not a constant, but the segments it fixed are still the
//! contract.
//!
//! A call matches a route when their segment counts agree, every literal
//! segment equals the route's segment, the route's dynamic segments accept
//! anything, and the methods agree (a `route`-style registration accepts
//! every method). A route registered at a router root names none of its own
//! prefix, so it is also offered once per mount prefix the project declares
//! ([`Evidence::mounts`]) - and any route matches a request it is a tail of,
//! for the mounts no file of the project spells out. The rule is `Hygiene`
//! tier and silent when nothing serves requests at all: a frontend-only scan
//! has nothing to join against, and claiming otherwise would report every
//! request in it.

use rustc_hash::FxHashMap;

use crate::analysis::taint::facts::FactTable;
use crate::checks::{CheckerFinding, last_segment};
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
fn segments_align(client: &[String], route: &[String]) -> bool {
    client
        .iter()
        .zip(route)
        .all(|(c, r)| r == "*" || r == "**" || c == r)
}

/// Is this a same-origin absolute path? Absolute URLs name another service
/// and are never joined.
fn local_path(path: &str) -> bool {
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

/// The arguments of a call instruction.
fn call_args(ins: &Instruction) -> Option<&[Operand]> {
    match ins {
        Instruction::CallStatic { args, .. }
        | Instruction::CallVirtual { args, .. }
        | Instruction::CallPointer { args, .. } => Some(args),
        _ => None,
    }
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

/// Strip the quotes IR string literals keep.
fn unquote(text: &str) -> &str {
    text.trim_start_matches(['"', '\'', '`'])
        .trim_end_matches(['"', '\'', '`'])
}

/// One piece of a path expression: fixed text, or a value the source
/// interpolates (`\`/users/${id}\``, `"/users/" + id`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    /// Literal text, already unquoted.
    Text(String),
    /// Anything whose value is not a constant here (a variable, a call, a
    /// field read): a wildcard segment in the resulting pattern.
    Open,
}

/// The instruction that defines `var`, if this function defines it.
fn definition(ir: &FunctionIR, var: VarId) -> Option<&Instruction> {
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
fn flatten(ir: &FunctionIR, operand: &Operand, out: &mut Vec<Piece>, depth: u32) -> bool {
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
fn path_pattern(ir: &FunctionIR, operand: &Operand) -> Option<String> {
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

/// Every variable that names the same object as `var` through plain
/// assignments, in either direction.
fn aliases(ir: &FunctionIR, var: VarId) -> Vec<VarId> {
    let mut group = vec![var];
    // Each pass can add at most one link; the bound keeps a malformed cycle
    // from spinning.
    for _ in 0..8 {
        let mut grew = false;
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let Instruction::Assign { dest, src } = ins else {
                    continue;
                };
                let Operand::Var(other) = src else {
                    continue;
                };
                if group.contains(dest) && !group.contains(other) {
                    group.push(*other);
                    grew = true;
                }
                if group.contains(other) && !group.contains(dest) {
                    group.push(*dest);
                    grew = true;
                }
            }
        }
        if !grew {
            break;
        }
    }
    group
}

/// The path and method a client call puts in an options object
/// (`{ url: "/api/users", method: "POST" }`).
///
/// The `url` key is what the shape is keyed by: generated SDKs (hey-api,
/// openapi-typescript-codegen, orval) all pass the request as one object, and a
/// local absolute `url` in one is a request the project makes. `path` is
/// deliberately not read - client-side routers take `{ path }` too.
fn options_request(ir: &FunctionIR, args: &[Operand]) -> Option<(String, Option<String>)> {
    let mut url: Option<String> = None;
    let mut method: Option<String> = None;
    for arg in args {
        let Operand::Var(var) = arg else {
            continue;
        };
        // The object may reach the call through copies (`v = obj`, or the
        // reverse when lowering hands the literal a name first), so every
        // variable in its assignment group is treated as one object.
        let group = aliases(ir, *var);
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let Instruction::StoreField {
                    base, field, src, ..
                } = ins
                else {
                    continue;
                };
                if !group.contains(base) {
                    continue;
                }
                match field.as_str() {
                    "url" | "uri" if url.is_none() => {
                        if let Some(path) = path_pattern(ir, src) {
                            url = Some(path);
                        }
                    }
                    "method" if method.is_none() => {
                        if let Operand::StringLiteral(text) = src {
                            method = Some(unquote(text).to_ascii_uppercase());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    url.map(|url| (url, method))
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
    /// Router mount prefixes the project declares (`prefix="/items"`,
    /// `app.use("/api", r)`, `r.Group("/v1")`).
    pub mounts: Vec<String>,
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
        for mount in other.mounts {
            if !self.mounts.contains(&mount) {
                self.mounts.push(mount);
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
        self.served.is_empty() && self.mounts.is_empty() && self.requests.is_empty()
    }
}

/// Callee names that mount a router under a prefix. The prefix is a literal
/// argument of the call, so the IR carries it without any framework detail.
const MOUNT_CALLS: &[&str] = &["include_router", "use", "mount", "group"];

/// Mount prefixes one program declares, from its own call instructions.
///
/// This is the only way a root-registered route (`@router.get("/{id}")` on a
/// router mounted with `prefix="/items"`) can be joined at all: the mount is
/// not part of the registration, and it may sit in another file of the same
/// project. The set stays bounded - every candidate is a path the project
/// itself writes - so a request still has to carry that literal to match.
fn mount_prefixes(irs: &[&FunctionIR]) -> Vec<String> {
    let mut mounts = Vec::new();
    for ir in irs {
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let (callee, args, arg_names) = match ins {
                    Instruction::CallStatic {
                        func,
                        args,
                        arg_names,
                        ..
                    } => (func, args, arg_names),
                    Instruction::CallVirtual {
                        method,
                        args,
                        arg_names,
                        ..
                    } => (method, args, arg_names),
                    _ => continue,
                };
                let mount_call = is_mount_callee(callee);
                for (index, arg) in args.iter().enumerate() {
                    let Operand::StringLiteral(text) = arg else {
                        continue;
                    };
                    // Either the callee mounts (`include_router`, `use`,
                    // `Group`) or the call names a prefix keyword, which is
                    // how a router is built already mounted
                    // (`APIRouter(prefix="/items")`, `Blueprint(url_prefix=)`).
                    let keyword = arg_names
                        .get(index)
                        .map(|name| name.to_ascii_lowercase())
                        .unwrap_or_default();
                    if !mount_call && !keyword.contains("prefix") {
                        continue;
                    }
                    let prefix = unquote(text);
                    // `/` mounts nothing (`app.use("/", r)` is the root
                    // middleware case) and a URL is not a prefix.
                    if prefix.len() > 1 && local_path(prefix) && !mounts.iter().any(|m| m == prefix)
                    {
                        mounts.push(prefix.to_string());
                    }
                }
            }
        }
    }
    mounts
}

/// Is this callee a router mount?
fn is_mount_callee(callee: &str) -> bool {
    let last = last_segment(callee).to_ascii_lowercase();
    MOUNT_CALLS.contains(&last.as_str())
}

/// 1-based line and column of a byte offset.
fn position(source: &str, offset: usize) -> (u32, u32) {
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
    let mut evidence = Evidence {
        mounts: mount_prefixes(irs),
        ..Evidence::default()
    };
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
                let Some(args) = call_args(ins) else {
                    continue;
                };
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
                let known =
                    is_client_call(&callee, facts) || is_client_call(last_segment(&callee), facts);
                // A vocabulary call names its path as the argument; a call
                // that hands a client an options object names it as `url`.
                let positional = if known {
                    args.first().and_then(|arg| path_pattern(ir, arg))
                } else {
                    None
                };
                let (path, method) = match positional {
                    Some(path) => (path, method_of(&callee).to_string()),
                    None => match options_request(ir, args).filter(|(url, _)| local_path(url)) {
                        Some((path, method)) => (
                            path,
                            method.unwrap_or_else(|| method_of(&callee).to_string()),
                        ),
                        None => continue,
                    },
                };
                let span = ir.instr_span(ins);
                let (line, column) = match span {
                    Some((start, _)) => position(source, start),
                    None => (0, 0),
                };
                let request = HttpRequest {
                    method,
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
    let mut served: Vec<(String, Vec<String>)> = evidence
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
    // A route registered at a router root carries none of its own prefix, so
    // it is offered once per prefix the project declares. Only patterns with
    // no literal segment are widened: a route that names its own path already
    // says where it is served.
    let root_registered: Vec<(String, Vec<String>)> = served
        .iter()
        .filter(|(_, route)| !route.iter().any(|s| s != "*" && s != "**"))
        .cloned()
        .collect();
    for (method, route) in root_registered {
        for mount in &evidence.mounts {
            let mut mounted = normalize(mount);
            mounted.extend(route.iter().cloned());
            served.push((method.clone(), mounted));
        }
    }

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
                // The severity ladder is the consumer's: an empty label makes
                // the reporter keep the rule registry's level, so the engine
                // holds no tier string (see `checks/leak`, and D4 in
                // docs/ENGINE_PURITY_REFACTOR.md).
                severity: String::new(),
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
