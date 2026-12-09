// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Object-level authorization: the relation a value-flow walk cannot see.
//!
//! A backward taint walk answers "can request data reach a dangerous
//! operation". Broken object-level authorization (OWASP A01, CWE-639) is a
//! different question: *may this principal act on this object?* Nothing
//! dangerous is called and no untrusted value reaches a sink, so a value-flow
//! engine is silent by construction - as Snyk's own write-up and the Absentia
//! paper both describe.
//!
//! This check asks the question the fact table can answer. For every object
//! finder the vocabulary knows ([`FactTable::idor_finder_sinks`]) whose key
//! is request-derived, it looks for one of two proofs over the lowered IR:
//!
//! * **scoped** - the query itself binds an owner field to a principal
//!   (`findOne({ _id: id, userId: req.user.id })`,
//!   `filter(id=id, owner=user)`);
//! * **guard** - a dominating branch compares the loaded record's owner field
//!   with a principal and has a reject path, so every *use* of the record
//!   happens on the authorized side
//!   (`if (doc.userId !== req.user.id) return res.sendStatus(403)`).
//!
//! A principal is an expression whose dotted path matches an
//! `auth_guard_hints` entry (`req.user`, `session.user`, `currentuser`,
//! `loggedinuser`, ...): the same vocabulary the taint engine already uses to
//! recognise "an authentication check happened". Ownership is a field name in
//! `idor_keys` (`tenant_id`, `workspace_id`, ...) or a name carrying the
//! conventional `_id` / `Id` / `ID` owner suffix.
//!
//! Two verdicts, because "a check is present but enforces the wrong
//! principal" is the half that matters - `if (doc.userId !==
//! req.params.userId)` compares the record against another *request* value:
//!
//! * [`UNPROVEN`] - no ownership proof at all (CWE-639, CWE-862);
//! * [`CONTRADICTED`] - a check exists and compares the owner field against
//!   request data instead of the principal (CWE-863).
//!
//! Both are review-level claims about code shape, not proven exploits: the
//! message names the missing proof, and the rule card says what to verify.

use rustc_hash::{FxHashMap, FxHashSet};

use crate::analysis::taint::facts::{FactTable, Provenance};
use crate::checks::{CheckerFinding, last_segment};
use crate::ir::function::{BlockId, FunctionIR, Instruction, Operand, Terminator, VarId};

mod owner;
use owner::*;
mod dominance;
use dominance::*;
mod proof;
use proof::*;

mod check;
pub(crate) use check::check;

/// Rule id: a request-keyed object load with no ownership proof.
pub(crate) const UNPROVEN: &str = "authz_object_access_unproven";
/// Rule id: a check exists but compares the owner against request data.
pub(crate) const CONTRADICTED: &str = "authz_object_access_contradicted";

/// Definition-chain walk cap: enough for `a = b; b = c; ...` lowering shapes,
/// small enough that a pathological chain stays cheap.
const MAX_HOPS: u8 = 12;

/// Comparison operators the guard proof accepts, folded for polarity.
fn is_equality(op: &str) -> bool {
    matches!(op, "==" | "===" | "eq" | "equals")
}

fn is_inequality(op: &str) -> bool {
    matches!(op, "!=" | "!==" | "ne")
}

/// Proof found for one request-keyed load.
enum Proof {
    /// The record is scoped to the principal by the query, or guarded before
    /// every use (or never used at all).
    Proven,
    /// A guard exists but compares the owner with request data.
    AgainstRequest(String),
    /// Nothing proves the record belongs to the caller.
    None,
}

/// Definition and naming index over one function.
struct FnIndex<'a> {
    ir: &'a FunctionIR,
    /// `var -> operands its definition consumes` (the value it derives from).
    defs: FxHashMap<VarId, Vec<Operand>>,
    /// `var -> the defining instruction`.
    instrs: FxHashMap<VarId, &'a Instruction>,
    /// `var -> dotted access path` (`req.user.id`), used for principal hints.
    dotted: FxHashMap<VarId, String>,
}

impl<'a> FnIndex<'a> {
    fn build(ir: &'a FunctionIR) -> Self {
        let mut defs: FxHashMap<VarId, Vec<Operand>> = FxHashMap::default();
        let mut instrs: FxHashMap<VarId, &'a Instruction> = FxHashMap::default();
        let mut dotted: FxHashMap<VarId, String> = FxHashMap::default();
        for block in ir.blocks.values() {
            for ins in &block.instructions {
                let Some(dest) = ins.dest() else { continue };
                instrs.insert(dest, ins);
                match ins {
                    Instruction::Assign { src, .. } => {
                        defs.insert(dest, vec![src.clone()]);
                    }
                    Instruction::Cast { src, .. } => {
                        defs.insert(dest, vec![src.clone()]);
                    }
                    Instruction::UnaryOp { src, .. } => {
                        defs.insert(dest, vec![src.clone()]);
                    }
                    Instruction::BinaryOp { lhs, rhs, .. } => {
                        defs.insert(dest, vec![lhs.clone(), rhs.clone()]);
                    }
                    Instruction::LoadField { base, field, .. } => {
                        defs.insert(dest, vec![Operand::Var(*base)]);
                        let root = dotted
                            .get(base)
                            .cloned()
                            .or_else(|| Self::bare_name(ir, *base))
                            .unwrap_or_default();
                        dotted.insert(dest, format!("{root}.{field}"));
                    }
                    Instruction::LoadElement { base, index, .. } => {
                        defs.insert(dest, vec![Operand::Var(*base), index.clone()]);
                        let root = dotted
                            .get(base)
                            .cloned()
                            .or_else(|| Self::bare_name(ir, *base))
                            .unwrap_or_default();
                        dotted.insert(dest, format!("{root}[]"));
                    }
                    Instruction::CallStatic { func, args, .. } => {
                        defs.insert(dest, args.clone());
                        let root = args
                            .first()
                            .and_then(Self::operand_dotted_static(ir, &dotted))
                            .unwrap_or_default();
                        dotted.insert(dest, format!("{root}{func}()"));
                    }
                    Instruction::CallVirtual {
                        method,
                        receiver,
                        args,
                        ..
                    } => {
                        let mut ops = vec![receiver.clone()];
                        ops.extend(args.iter().cloned());
                        defs.insert(dest, ops);
                        let root =
                            Self::operand_dotted_static(ir, &dotted)(receiver).unwrap_or_default();
                        dotted.insert(dest, format!("{root}.{method}()"));
                    }
                    _ => {}
                }
            }
        }
        Self {
            ir,
            defs,
            instrs,
            dotted,
        }
    }

    fn bare_name(ir: &FunctionIR, var: VarId) -> Option<String> {
        ir.var_metadata
            .get(&var)
            .and_then(|m| m.source_name.clone())
    }

    fn operand_dotted_static<'b>(
        ir: &'b FunctionIR,
        dotted: &'b FxHashMap<VarId, String>,
    ) -> impl Fn(&Operand) -> Option<String> + 'b {
        move |op: &Operand| match op {
            Operand::Var(v) => dotted.get(v).cloned().or_else(|| Self::bare_name(ir, *v)),
            _ => None,
        }
    }

    /// Does this value's dotted path name a principal (`req.user.id`)?
    ///
    /// Hint matching is the pack's substring rule over the lowercased path,
    /// exactly as the auth-guard vocabulary is consulted elsewhere.
    fn is_principal(&self, var: VarId, facts: &FactTable) -> bool {
        let Some(path) = self.dotted.get(&var) else {
            return false;
        };
        let path = path.to_ascii_lowercase();
        facts
            .auth_guard_hints
            .iter()
            .any(|hint| !hint.is_empty() && path.contains(hint.as_str()))
    }

    /// Is this value derived from a formal parameter of the function?
    fn param_derived(&self, var: VarId) -> bool {
        self.reaches(var, &mut FxHashSet::default(), MAX_HOPS, &|v| {
            self.ir.parameters.contains(&v)
        })
    }

    /// Generic definition-chain reachability with a cycle guard.
    fn reaches(
        &self,
        var: VarId,
        seen: &mut FxHashSet<VarId>,
        hops: u8,
        hit: &dyn Fn(VarId) -> bool,
    ) -> bool {
        if hops == 0 || !seen.insert(var) {
            return false;
        }
        if hit(var) {
            return true;
        }
        let Some(ops) = self.defs.get(&var) else {
            return false;
        };
        ops.iter().any(|op| match op {
            Operand::Var(v) => self.reaches(*v, seen, hops - 1, hit),
            _ => false,
        })
    }

    /// Is this value a record handed back by a call (the loader result), as
    /// opposed to a value carried by the request? Ownership lives on records,
    /// so this is what separates `doc.userId` from `req.params.userId`.
    fn record_root(&self, var: VarId) -> bool {
        let mut cur = var;
        for _ in 0..MAX_HOPS {
            match self.instrs.get(&cur) {
                Some(
                    Instruction::CallStatic { .. }
                    | Instruction::CallVirtual { .. }
                    | Instruction::CallPointer { .. },
                ) => return true,
                Some(
                    Instruction::Assign {
                        src: Operand::Var(v),
                        ..
                    }
                    | Instruction::Cast {
                        src: Operand::Var(v),
                        ..
                    },
                ) => cur = *v,
                _ => return false,
            }
        }
        false
    }

    /// Is this variable a query payload the body builds field by field
    /// (`{ _id: id }`)? Payloads are excluded from the record candidates:
    /// they are the call's input, not the object it reads.
    fn is_payload_object(&self, var: VarId, facts: &FactTable) -> bool {
        self.ir.blocks.values().any(|b| {
            b.instructions.iter().any(|ins| {
                matches!(ins, Instruction::StoreField { base, field, .. }
                    if *base == var && facts.idor_keys.contains(field))
            })
        })
    }

    /// The object an address-of argument names (`&u` -> `u`). Go and C
    /// finders write the record through an out-parameter and return an error
    /// or a handle, so the record is the argument, not the call result.
    fn pointee_of(&self, var: VarId) -> Option<VarId> {
        let mut cur = var;
        let mut seen = false;
        for _ in 0..MAX_HOPS {
            match self.instrs.get(&cur) {
                Some(Instruction::AddressOf { src, .. }) => {
                    cur = *src;
                    seen = true;
                }
                Some(Instruction::UnaryOp {
                    op,
                    src: Operand::Var(v),
                    ..
                }) if op == "&" || op == "*" => {
                    cur = *v;
                    seen = true;
                }
                Some(Instruction::Cast {
                    src: Operand::Var(v),
                    ..
                }) => cur = *v,
                _ => break,
            }
        }
        seen.then_some(cur)
    }

    /// The owner field a *record* carries (`doc.userId` -> `userId`), through
    /// `Assign`/`Cast` chains.
    fn owner_field_of(&self, var: VarId, facts: &FactTable) -> Option<String> {
        let mut cur = var;
        for _ in 0..MAX_HOPS {
            match self.instrs.get(&cur)? {
                Instruction::LoadField { base, field, .. }
                    if is_owner_field(field, facts) && self.record_root(*base) =>
                {
                    return Some(field.clone());
                }
                Instruction::Assign {
                    src: Operand::Var(v),
                    ..
                }
                | Instruction::Cast {
                    src: Operand::Var(v),
                    ..
                } => cur = *v,
                _ => return None,
            }
        }
        None
    }

    /// The identity key an object literal carries for a request value:
    /// `{ _id: req.params.id }` -> `_id`.
    fn identity_key_of(&self, var: VarId, facts: &FactTable) -> Option<String> {
        for block in self.ir.blocks.values() {
            for ins in &block.instructions {
                if let Instruction::StoreField {
                    base, field, src, ..
                } = ins
                    && basis_contains(self.ir, *base, var)
                    && facts.idor_keys.contains(field)
                    && let Operand::Var(v) = src
                    && self.param_derived(*v)
                    && !self.is_principal(*v, facts)
                {
                    return Some(field.clone());
                }
            }
        }
        None
    }

    /// Does the value provide an owner binding for a principal (the scoped
    /// proof): a stored owner field whose value is a principal.
    fn scoped_owner(&self, var: VarId, facts: &FactTable) -> Option<String> {
        for block in self.ir.blocks.values() {
            for ins in &block.instructions {
                if let Instruction::StoreField {
                    base, field, src, ..
                } = ins
                    && basis_contains(self.ir, *base, var)
                    && is_owner_field(field, facts)
                    && let Operand::Var(v) = src
                    && self.is_principal(*v, facts)
                {
                    return Some(field.clone());
                }
            }
        }
        None
    }

    /// Every variable that carries the loaded record: the load result and
    /// whatever copies of it the body binds (`const doc = ...`).
    fn alias_set(&self, loaded: VarId) -> FxHashSet<VarId> {
        let mut aliases: FxHashSet<VarId> = FxHashSet::default();
        aliases.insert(loaded);
        loop {
            let mut grew = false;
            for block in self.ir.blocks.values() {
                for ins in &block.instructions {
                    match ins {
                        Instruction::Assign {
                            dest,
                            src: Operand::Var(v),
                        }
                        | Instruction::Cast {
                            dest,
                            src: Operand::Var(v),
                            ..
                        } if aliases.contains(v) && aliases.insert(*dest) => grew = true,
                        // A pointer and its pointee are one object: Go and C
                        // out-parameter calls hand the record to the callee as
                        // `&u`, and the body then reads `u`.
                        Instruction::UnaryOp {
                            dest,
                            src: Operand::Var(v),
                            ..
                        } if aliases.contains(v) && aliases.insert(*dest) => grew = true,
                        Instruction::UnaryOp {
                            dest,
                            src: Operand::Var(v),
                            ..
                        } if aliases.contains(dest) && aliases.insert(*v) => grew = true,
                        Instruction::AddressOf { dest, src }
                            if aliases.contains(src) && aliases.insert(*dest) =>
                        {
                            grew = true;
                        }
                        Instruction::AddressOf { dest, src }
                            if aliases.contains(dest) && aliases.insert(*src) =>
                        {
                            grew = true;
                        }
                        _ => {}
                    }
                }
            }
            if !grew {
                return aliases;
            }
        }
    }

    /// Every block that *uses* the record: reads a field of it, passes it on,
    /// or returns it. Pure copies and the load itself are not uses.
    fn uses_of(
        &self,
        aliases: &FxHashSet<VarId>,
        loaded_at: (BlockId, usize),
    ) -> FxHashSet<BlockId> {
        let mut uses = FxHashSet::default();
        for (bid, block) in &self.ir.blocks {
            for (idx, ins) in block.instructions.iter().enumerate() {
                if (*bid, idx) == loaded_at || is_copy_of(ins, aliases) {
                    continue;
                }
                if aliases.iter().any(|v| instruction_reads(ins, *v)) {
                    uses.insert(*bid);
                }
            }
            if let Terminator::Return {
                src: Some(Operand::Var(v)),
            } = &block.terminator
                && aliases.contains(v)
            {
                uses.insert(*bid);
            }
        }
        uses
    }
}

/// How one side of a comparison reads.
#[derive(PartialEq, Eq)]
enum Side {
    /// The record's owner field.
    Owner(String),
    /// The authenticated principal (`req.user.id`).
    Principal,
    /// Request data (`req.params.userId`).
    Request,
    /// Some other server-side value (a literal, a config lookup).
    Server,
}
