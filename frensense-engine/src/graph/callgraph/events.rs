// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Event registration and dispatch: `bus.on("x", handler)` makes `handler` the
//! target of `bus.emit("x", v)`.
//!
//! The emitter is a library object, so no receiver class resolves and the emit
//! site used to have no target at all. Split out of `builder.rs` so the event
//! shape keeps its own code.

use rustc_hash::FxHashMap;

use super::{CallGraph, CallTarget, CallGraphBuilder, facts::FnFacts};
use crate::ir::function::*;

/// `bus.on(event, handler)` in one function.
struct Registration {
    receiver: VarId,
    event: Option<String>,
    handler: String,
}

/// `bus.emit(event, ...)` in one function: the site the handler feeds.
struct Dispatch {
    site: (String, (usize, usize)),
    receiver: VarId,
    event: Option<String>,
}

impl<'a> CallGraphBuilder<'a> {
    /// Link a dispatch site (`emit`, `trigger`, `dispatch`) to the handlers
    /// registered on the same receiver in the same function, preferring the
    /// same event name when both sides spell one.
    pub(super) fn install_event_edges(
        &self,
        graph: &mut CallGraph,
        facts: &FxHashMap<&str, FnFacts>,
    ) {
        const REGISTER: [&str; 3] = ["on", "once", "addListener"];
        const DISPATCH: [&str; 3] = ["emit", "trigger", "dispatch"];
        for (fname, ir) in self.irs {
            let Some(f) = facts.get(fname.as_str()) else {
                continue;
            };
            let mut registrations: Vec<Registration> = Vec::new();
            let mut dispatches: Vec<Dispatch> = Vec::new();
            for block in ir.blocks.values() {
                for (idx, instr) in block.instructions.iter().enumerate() {
                    let Instruction::CallVirtual {
                        method,
                        receiver: Operand::Var(r),
                        args,
                        ..
                    } = instr
                    else {
                        continue;
                    };
                    let event = args.iter().find_map(|a| match a {
                        Operand::StringLiteral(s) => Some(s.trim_matches('"').to_string()),
                        _ => None,
                    });
                    if REGISTER.contains(&method.as_str()) {
                        for a in args {
                            let handler = match a {
                                Operand::StringLiteral(name) => Some(name.clone()),
                                Operand::Var(v) => self.follow_alias_to_fn(*v, f),
                                _ => None,
                            };
                            if let Some(h) = handler
                                && self.irs.contains_key(&h)
                            {
                                registrations.push(Registration {
                                    receiver: *r,
                                    event: event.clone(),
                                    handler: h,
                                });
                            }
                        }
                    } else if DISPATCH.contains(&method.as_str()) {
                        dispatches.push(Dispatch {
                            site: ((*fname).clone(), (block.id.0, idx)),
                            receiver: *r,
                            event,
                        });
                    }
                }
            }
            for d in dispatches {
                for reg in &registrations {
                    if self.alias_root(f, d.receiver) != self.alias_root(f, reg.receiver) {
                        continue;
                    }
                    if let (Some(a), Some(b)) = (&d.event, &reg.event)
                        && a != b
                    {
                        continue;
                    }
                    let entry = graph.sites.entry(d.site.clone()).or_default();
                    let target = CallTarget::Function(reg.handler.clone());
                    if !entry.contains(&target) {
                        entry.push(target);
                        entry.sort();
                    }
                    graph.unresolved.remove(&d.site);
                }
            }
        }
    }

    /// The variable at the end of `v`'s copy chain.
    fn alias_root(&self, f: &FnFacts, v: VarId) -> VarId {
        let mut cur = v;
        for _ in 0..32 {
            match f.aliases.get(&cur) {
                Some(&next) if next != cur => cur = next,
                _ => break,
            }
        }
        cur
    }

}
