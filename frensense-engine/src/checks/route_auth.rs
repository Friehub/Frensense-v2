// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Route authentication coverage for TypeScript HTTP handlers.
//!
//! A sensitive route handler must either carry an auth guard at its entry
//! (middleware argument, `router.use(...)`, or decorator such as
//! `@UseGuards(AuthGuard)`) or execute an auth-conditioned branch that rejects
//! and exits before the sensitive operation. Public credential entry points
//! (login, signup, password reset, ...) are exempt.

use crate::analysis::forward::auth_guard::auth_branch_guards_action;
use crate::analysis::forward::predicates::{receiver_call_path, var_member_path};
use crate::analysis::taint::facts::{FactTable, Provenance};
use crate::checks::{CheckerFinding, last_segment};
use crate::ir::control::dominators;
use crate::ir::function::{BlockId, FunctionIR, Instruction};

/// Rule id: a sensitive route handler lacks an effective authentication guard.
pub(crate) const RULE: &str = "route_auth_missing";

struct SensitiveAction {
    block: BlockId,
    span: Option<(usize, usize)>,
    label: &'static str,
}

/// Run route authentication coverage over one function.
pub(crate) fn check(ir: &FunctionIR, facts: &FactTable) -> Vec<CheckerFinding> {
    if ir.language != "typescript" || ir.route_paths.is_empty() {
        return Vec::new();
    }
    let route_text = ir.route_paths.join(" ");
    let context_text = route_text.clone() + " " + &ir.name;
    if facts.credential_context_matches(&context_text) {
        return Vec::new();
    }
    if ir
        .entry_guards
        .iter()
        .any(|g| facts.auth_guard_path_matches(g))
    {
        return Vec::new();
    }
    let mutating = ir.route_paths.iter().any(|r| {
        matches!(
            r.split_whitespace().next(),
            Some("POST" | "PUT" | "PATCH" | "DELETE" | "ANY")
        )
    });
    let privileged_route = is_privileged_name(&route_text);
    let mut actions = collect_actions(ir, facts, mutating, privileged_route);
    if actions.is_empty() {
        return Vec::new();
    }
    actions.sort_by_key(|a| (a.span.map(|s| s.0).unwrap_or(usize::MAX), a.block.0));
    let doms = dominators(ir);
    let unguarded = actions
        .into_iter()
        .find(|a| !auth_branch_guards_action(ir, facts, &doms, a.block));
    let Some(action) = unguarded else {
        return Vec::new();
    };
    vec![CheckerFinding {
        function: ir.name.clone(),
        rule: RULE.to_string(),
        message: String::new(),
        params: vec![("route", route_text), ("action", action.label.to_string())],
        span: action.span,
        severity: String::new(),
        provenance: Provenance::Spec,
    }]
}

fn collect_actions(
    ir: &FunctionIR,
    facts: &FactTable,
    mutating: bool,
    privileged_route: bool,
) -> Vec<SensitiveAction> {
    let mut out = Vec::new();
    for (bid, block) in &ir.blocks {
        for ins in &block.instructions {
            let label = match ins {
                Instruction::CallStatic { func, .. } => {
                    action_for_call(func, ir, facts, mutating, privileged_route)
                }
                Instruction::CallVirtual {
                    method, receiver, ..
                } => {
                    let path = receiver_call_path(ir, receiver, method);
                    action_for_call(&path, ir, facts, mutating, privileged_route)
                }
                Instruction::LoadField { dest, .. } => {
                    let path = var_member_path(ir, *dest, 0);
                    is_request_data_path(&path, facts).then_some("request data access")
                }
                _ => None,
            };
            if let Some(label) = label {
                out.push(SensitiveAction {
                    block: *bid,
                    span: ir.instr_span(ins),
                    label,
                });
            }
        }
    }
    out
}

fn action_for_call(
    path: &str,
    ir: &FunctionIR,
    facts: &FactTable,
    mutating: bool,
    privileged_route: bool,
) -> Option<&'static str> {
    if path.is_empty() || facts.auth_guard_path_matches(path) || is_response_or_log_call(path) {
        return None;
    }
    let last = last_segment(path);
    if facts.is_idor_finder_sink(last) {
        return Some("database query");
    }
    let lang = Some(ir.language.as_str());
    if facts.sink_signature_for_language(path, lang).is_some()
        || facts.sink_signature_for_language(last, lang).is_some()
    {
        return Some("dangerous operation");
    }
    if is_privileged_name(path) {
        return Some("privileged action");
    }
    (mutating || privileged_route).then_some("route handler action")
}

fn is_response_or_log_call(path: &str) -> bool {
    let last = last_segment(path).to_ascii_lowercase();
    if matches!(
        last.as_str(),
        "send"
            | "json"
            | "status"
            | "sendstatus"
            | "end"
            | "redirect"
            | "render"
            | "setheader"
            | "header"
            | "writehead"
            | "next"
            | "log"
            | "warn"
            | "error"
            | "debug"
    ) {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    lower.starts_with("console.") || lower.starts_with("logger.")
}

fn is_request_data_path(path: &str, facts: &FactTable) -> bool {
    if path.is_empty() || facts.auth_guard_path_matches(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    [
        ".body", ".query", ".params", ".headers", ".cookies", ".files", ".form", ".json",
        ".rawbody",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_privileged_name(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "admin",
        "internal",
        "manage",
        "privilege",
        "permission",
        "role",
        "grant",
        "revoke",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}
