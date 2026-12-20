// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Route metadata attachment: registration paths, path parameters, and
//! entry guards supplied by middleware or decorators.

use rustc_hash::FxHashMap;

use crate::analysis::taint::facts::FactTable;
use crate::ir::function::FunctionIR;
use frensense_lang::NodeRole;

use super::{function_name_of, is_route_registration};

/// Converter keywords Flask, Starlette and Django accept in front of (or
/// after) a path parameter's name.
fn is_path_converter(part: &str) -> bool {
    matches!(
        part.trim().trim_start_matches('*'),
        "int"
            | "str"
            | "float"
            | "path"
            | "uuid"
            | "any"
            | "slug"
            | "string"
            | "boolean"
            | "decimal"
    )
}

/// Path parameter names a route pattern declares: Express/Fastify `:id`,
/// Flask/Django `<int:user_id>` / `<user_id>`, FastAPI/Starlette `{user_id}`.
/// Regex-constrained parameters keep the name, and everything else is ignored.
pub(super) fn path_param_names(pattern: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b':' => {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    names.push(pattern[start..end].to_string());
                }
                i = end;
            }
            b'<' | b'{' => {
                let close = if bytes[i] == b'<' { b'>' } else { b'}' };
                let Some(rel) = bytes[i + 1..].iter().position(|c| *c == close) else {
                    break;
                };
                let inner = &pattern[i + 1..i + 1 + rel];
                let parts: Vec<&str> = inner.split(':').collect();
                let name = parts
                    .iter()
                    .rev()
                    .find(|p| !is_path_converter(p))
                    .or_else(|| parts.first())
                    .copied()
                    .unwrap_or(inner)
                    .trim_start_matches('*');
                let name = name.trim();
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    names.push(name.to_string());
                }
                i += rel + 2;
            }
            _ => i += 1,
        }
    }
    names.dedup();
    names
}

/// The quoted route pattern an argument carries, if it is one.
fn route_literal(node: tree_sitter::Node<'_>, source: &str, decorator: bool) -> Option<String> {
    let text = source.get(node.start_byte()..node.end_byte())?.trim();
    let bytes = text.as_bytes();
    let quote = *bytes.first()?;
    if !matches!(quote, b'"' | b'\'' | b'`') {
        return None;
    }
    let inner = text.get(1..text.len().checked_sub(1)?)?;
    let path_shaped = inner.is_empty()
        || inner.starts_with('/')
        || inner.starts_with(':')
        || inner.starts_with('*')
        || inner.contains(['/', ':', '{', '<', '[']);
    (path_shaped || (decorator && !inner.is_empty())).then(|| inner.to_string())
}

/// The URL a Next.js route file serves, from its directory shape:
/// `app/api/users/[id]/route.ts` -> `/api/users/:id`, `pages/api/[id].ts` ->
/// `/api/:id`.
fn nextjs_route_path(path: &str) -> Option<String> {
    let normalised = path.replace('\\', "/");
    let file = normalised.rsplit('/').next()?;
    let is_app_route = (normalised.starts_with("app/") || normalised.contains("/app/"))
        && matches!(
            file,
            "route.ts" | "route.js" | "route.tsx" | "route.jsx" | "route.mjs"
        );
    let is_pages_api = normalised.starts_with("pages/api/") || normalised.contains("/pages/api/");
    if !is_app_route && !is_pages_api {
        return None;
    }
    let start = if is_app_route {
        normalised
            .find("/app/")
            .map(|i| i + 5)
            .or_else(|| normalised.starts_with("app/").then_some(4))?
    } else {
        normalised
            .find("/pages")
            .map(|i| i + 6)
            .or_else(|| normalised.starts_with("pages/").then_some(5))?
    };
    let mut segments: Vec<String> = Vec::new();
    for segment in normalised[start..].split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == file && !segment.contains('[') {
            continue;
        }
        if let Some(open) = segment.find('[') {
            let rest = &segment[open + 1..];
            if let Some(close) = rest.find(']') {
                let name = rest[..close]
                    .trim_start_matches('[')
                    .trim_start_matches("...");
                if !name.is_empty() {
                    segments.push(format!(":{name}"));
                }
                continue;
            }
        }
        segments.push(segment.to_string());
    }
    Some(format!("/{}", segments.join("/")))
}

/// Path parameters a Next.js route file declares.
pub(super) fn nextjs_route_params(path: &str) -> Vec<String> {
    let normalised = path.replace('\\', "/");
    let file = normalised.rsplit('/').next().unwrap_or("");
    let is_app_route = (normalised.starts_with("app/") || normalised.contains("/app/"))
        && matches!(
            file,
            "route.ts" | "route.js" | "route.tsx" | "route.jsx" | "route.mjs"
        );
    let is_pages_api = (normalised.starts_with("pages/api/") || normalised.contains("/pages/api/"))
        && !is_app_route;
    if !is_app_route && !is_pages_api {
        return Vec::new();
    }
    let mut params = Vec::new();
    for segment in normalised.split('/') {
        let Some(open) = segment.find('[') else {
            continue;
        };
        let rest = &segment[open + 1..];
        let Some(close) = rest.find(']') else {
            continue;
        };
        let name = rest[..close]
            .trim_start_matches('[')
            .trim_start_matches("...");
        if !name.is_empty() {
            params.push(name.to_string());
        }
    }
    params
}

/// HTTP method a registration call names, `ANY` for catch-alls.
fn route_method_of(callee: &str) -> &'static str {
    let lower = callee.trim_start_matches('@').to_ascii_lowercase();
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

struct RouteCall<'t> {
    node: tree_sitter::Node<'t>,
    callee: String,
    args: Vec<tree_sitter::Node<'t>>,
}

struct PendingGuard {
    receiver: String,
    offset: usize,
    name: String,
}

fn is_decorator_text(text: &str) -> bool {
    let t = text.trim();
    t.starts_with('@') || t.starts_with("#[")
}

fn receiver_root(callee: &str) -> String {
    callee
        .rsplit_once('.')
        .map(|(recv, _)| recv.rsplit('.').next().unwrap_or(recv).trim().to_string())
        .unwrap_or_default()
}

fn guard_name(
    node: tree_sitter::Node<'_>,
    source: &str,
    spec: &dyn frensense_lang::spec::LanguageSpec,
) -> Option<String> {
    if let NodeRole::Call { callee_field, .. } = spec.classify(node.kind()) {
        let callee = node.child_by_field_name(callee_field.as_ref())?;
        let text = source.get(callee.start_byte()..callee.end_byte())?.trim();
        return (!text.is_empty()).then(|| text.to_string());
    }
    if spec.is_function_value(node.kind()) {
        return None;
    }
    let text = source.get(node.start_byte()..node.end_byte())?.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn decorated_function(
    call: tree_sitter::Node<'_>,
    source: &str,
    spec: &dyn frensense_lang::spec::LanguageSpec,
) -> Option<String> {
    let mut cur = call.parent();
    let attr = loop {
        let node = cur?;
        if is_decorator_text(&source[node.start_byte()..node.end_byte()]) {
            break node;
        }
        cur = node.parent();
    };
    let mut sib = attr.next_named_sibling();
    while let Some(node) = sib {
        if is_decorator_text(&source[node.start_byte()..node.end_byte()]) {
            sib = node.next_named_sibling();
            continue;
        }
        if spec.is_function_node(node.kind()) || spec.is_function_value(node.kind()) {
            return function_name_of(node, source, spec);
        }
        return None;
    }
    None
}

fn collect_route_calls<'t>(
    tree: &'t tree_sitter::Tree,
    source: &str,
    spec: &dyn frensense_lang::spec::LanguageSpec,
) -> Vec<RouteCall<'t>> {
    let mut calls = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if let NodeRole::Call {
            callee_field,
            args_field,
        } = spec.classify(node.kind())
            && let (Some(callee), Some(args)) = (
                node.child_by_field_name(callee_field.as_ref()),
                node.child_by_field_name(args_field.as_ref()),
            )
        {
            let mut ac = args.walk();
            calls.push(RouteCall {
                node,
                callee: source[callee.start_byte()..callee.end_byte()].to_string(),
                args: args.named_children(&mut ac).collect(),
            });
        }
        let mut c = node.walk();
        for kid in node.named_children(&mut c) {
            stack.push(kid);
        }
    }
    calls.sort_by_key(|c| c.node.start_byte());
    calls
}

#[derive(Default)]
struct RouteMetadata {
    targets: Vec<(String, Vec<String>)>,
    paths: Vec<(String, String)>,
    guards: Vec<(String, String)>,
}

impl RouteMetadata {
    fn record(&mut self, name: &str, route: &str, params: Vec<String>, guards: Vec<String>) {
        self.paths.push((name.to_string(), route.to_string()));
        self.targets.push((name.to_string(), params));
        for guard in guards {
            self.guards.push((name.to_string(), guard));
        }
    }

    fn add_nextjs(&mut self, path: &str, names: &[String]) {
        let Some(file_route) = nextjs_route_path(path) else {
            return;
        };
        let params = nextjs_route_params(path);
        let normalised = path.replace('\\', "/");
        let pages_api = (normalised.starts_with("pages/api/")
            || normalised.contains("/pages/api/"))
            && !(normalised.starts_with("app/") || normalised.contains("/app/"));
        for name in names {
            let route = if pages_api {
                (name == "handler" || name == "default").then(|| format!("ANY {file_route}"))
            } else {
                matches!(
                    name.as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
                )
                .then(|| format!("{name} {file_route}"))
            };
            if let Some(route) = route {
                self.record(name, &route, params.clone(), Vec::new());
            }
        }
    }

    fn apply(self, irs: &mut FxHashMap<String, FunctionIR>) {
        for (name, params) in self.targets {
            if let Some(ir) = irs.get_mut(&name) {
                for p in params {
                    if !ir.route_params.contains(&p) {
                        ir.route_params.push(p);
                    }
                }
            }
        }
        for (name, route) in self.paths {
            if let Some(ir) = irs.get_mut(&name)
                && !ir.route_paths.contains(&route)
            {
                ir.route_paths.push(route);
            }
        }
        for (name, guard) in self.guards {
            if let Some(ir) = irs.get_mut(&name)
                && !ir
                    .entry_guards
                    .iter()
                    .any(|g| g.eq_ignore_ascii_case(&guard))
            {
                ir.entry_guards.push(guard);
            }
        }
    }
}

pub(super) fn attach_route_params(
    irs: &mut FxHashMap<String, FunctionIR>,
    tree: &tree_sitter::Tree,
    path: &str,
    source: &str,
    spec: &'static dyn frensense_lang::spec::LanguageSpec,
    facts: Option<&FactTable>,
) {
    let mut meta = RouteMetadata::default();
    let mut pending_guards: Vec<PendingGuard> = Vec::new();

    for call in collect_route_calls(tree, source, spec) {
        if !is_route_registration(&call.callee, path, spec, facts) {
            continue;
        }
        let last = call
            .callee
            .rsplit('.')
            .next()
            .unwrap_or(&call.callee)
            .trim();
        if last == "use" {
            let receiver = receiver_root(&call.callee);
            for a in &call.args {
                if a.kind().contains("string") {
                    continue;
                }
                if let Some(name) = guard_name(*a, source, spec) {
                    pending_guards.push(PendingGuard {
                        receiver: receiver.clone(),
                        offset: call.node.start_byte(),
                        name,
                    });
                }
            }
            continue;
        }
        let decorator = call.node.parent().is_some_and(|p| {
            let mut cur = Some(p);
            while let Some(n) = cur {
                if is_decorator_text(&source[n.start_byte()..n.end_byte()]) {
                    return true;
                }
                if spec.is_function_node(n.kind()) {
                    return false;
                }
                cur = n.parent();
            }
            false
        });
        let Some(pattern) = call
            .args
            .iter()
            .find_map(|a| route_literal(*a, source, decorator))
        else {
            continue;
        };
        let params = path_param_names(&pattern);
        let method = route_method_of(&call.callee);
        let route = format!("{method} {pattern}");
        let receiver = receiver_root(&call.callee);
        let mut route_guards: Vec<String> = pending_guards
            .iter()
            .filter(|g| g.offset < call.node.start_byte() && g.receiver == receiver)
            .map(|g| g.name.clone())
            .collect();
        let non_strings: Vec<tree_sitter::Node> = call
            .args
            .iter()
            .copied()
            .filter(|a| !a.kind().contains("string"))
            .collect();
        if let Some(name) = decorated_function(call.node, source, spec) {
            meta.record(&name, &route, params, Vec::new());
            continue;
        }
        if decorator {
            continue;
        }
        let Some((handler, middlewares)) = non_strings.split_last() else {
            continue;
        };
        for m in middlewares {
            if let Some(name) = guard_name(*m, source, spec) {
                route_guards.push(name);
            }
        }
        let target = if spec.is_function_value(handler.kind()) {
            format!("<{}:handler@{}>", path, handler.start_byte())
        } else {
            let text = source[handler.start_byte()..handler.end_byte()].trim();
            crate::checks::last_segment(text).to_string()
        };
        meta.record(&target, &route, params, route_guards);
    }

    // Next.js: the file is the registration. App Router files export one
    // function per HTTP method; a pages/api file default-exports one handler
    // that serves every method.
    let names: Vec<String> = irs.keys().cloned().collect();
    meta.add_nextjs(path, &names);
    meta.apply(irs);
}
