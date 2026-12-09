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

/// Is `field` an ownership field: a declared IDOR key, or the conventional
/// `*_id` / `*Id` / `*ID` owner suffix.
///
/// The suffix rule is a *shape* rule, named here rather than hidden: an ORM
/// schema names its foreign keys this way, and a name-only rule keeps the
/// check working on schemas the fact table has never seen.
fn is_owner_field(field: &str, facts: &FactTable) -> bool {
    if facts.idor_keys.contains(field) {
        return true;
    }
    let stripped = field
        .strip_suffix("_id")
        .or_else(|| field.strip_suffix("Id"))
        .or_else(|| field.strip_suffix("ID"));
    // A bare `id` / `_id` names the object's own key, not its owner.
    stripped.is_some_and(|root| !root.is_empty() && root != "i" && root != "_")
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

/// Is the instruction a pure copy of one of `aliases`?
fn is_copy_of(ins: &Instruction, aliases: &FxHashSet<VarId>) -> bool {
    if let Instruction::AddressOf { src, .. } = ins {
        return aliases.contains(src);
    }
    matches!(
        ins,
        Instruction::Assign {
            src: Operand::Var(v),
            ..
        } | Instruction::Cast {
            src: Operand::Var(v),
            ..
        } | Instruction::UnaryOp {
            src: Operand::Var(v),
            ..
        } if aliases.contains(v)
    )
}

/// `base` is `root`, or a value derived from it through assignments.
fn basis_contains(ir: &FunctionIR, base: VarId, root: VarId) -> bool {
    if base == root {
        return true;
    }
    let mut cur = base;
    for _ in 0..MAX_HOPS {
        let mut next = None;
        'outer: for block in ir.blocks.values() {
            for ins in &block.instructions {
                if let Instruction::Assign {
                    dest,
                    src: Operand::Var(v),
                } = ins
                    && *dest == cur
                {
                    if *v == root {
                        return true;
                    }
                    next = Some(*v);
                    break 'outer;
                }
            }
        }
        match next {
            Some(v) => cur = v,
            None => return false,
        }
    }
    false
}

/// Does the instruction read `var` as an input?
fn instruction_reads(ins: &Instruction, var: VarId) -> bool {
    let reads = |op: &Operand| matches!(op, Operand::Var(v) if *v == var);
    match ins {
        Instruction::AddressOf { src, .. } => *src == var,
        Instruction::Assign { src, .. }
        | Instruction::Cast { src, .. }
        | Instruction::UnaryOp { src, .. } => reads(src),
        Instruction::BinaryOp { lhs, rhs, .. } => reads(lhs) || reads(rhs),
        Instruction::LoadField { base, .. } => *base == var,
        Instruction::LoadElement { base, index, .. } => *base == var || reads(index),
        Instruction::StoreField { base, src, .. } => *base == var || reads(src),
        Instruction::StoreElement {
            base, index, src, ..
        } => *base == var || reads(index) || reads(src),
        Instruction::CallStatic { args, .. } => args.iter().any(reads),
        Instruction::CallVirtual { receiver, args, .. } => {
            reads(receiver) || args.iter().any(reads)
        }
        Instruction::CallPointer { func_ptr, args, .. } => {
            reads(func_ptr) || args.iter().any(reads)
        }
        Instruction::Await { promise, .. } => reads(promise),
        _ => false,
    }
}

/// Dominator sets per block (iterative, over the block graph).
fn dominators(ir: &FunctionIR) -> FxHashMap<BlockId, FxHashSet<BlockId>> {
    let all: FxHashSet<BlockId> = ir.blocks.keys().copied().collect();
    let entry = ir.entry_block;
    let mut dom: FxHashMap<BlockId, FxHashSet<BlockId>> = ir
        .blocks
        .keys()
        .map(|b| {
            if *b == entry {
                let mut s = FxHashSet::default();
                s.insert(entry);
                (*b, s)
            } else {
                (*b, all.clone())
            }
        })
        .collect();
    loop {
        let mut changed = false;
        for (bid, block) in &ir.blocks {
            if *bid == entry {
                continue;
            }
            let mut new: Option<FxHashSet<BlockId>> = None;
            for pred in &block.predecessors {
                let Some(pdom) = dom.get(pred) else { continue };
                new = Some(match new {
                    None => pdom.clone(),
                    Some(acc) => acc.intersection(pdom).copied().collect(),
                });
            }
            let mut new = new.unwrap_or_default();
            new.insert(*bid);
            if dom.get(bid) != Some(&new) {
                dom.insert(*bid, new);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    dom
}

/// Can `from` reach `to` by following successors?
fn can_reach(ir: &FunctionIR, from: BlockId, to: BlockId) -> bool {
    if from == to {
        return true;
    }
    let mut seen: FxHashSet<BlockId> = FxHashSet::default();
    let mut queue = vec![from];
    seen.insert(from);
    while let Some(b) = queue.pop() {
        let Some(block) = ir.blocks.get(&b) else {
            continue;
        };
        for next in &block.successors {
            if *next == to {
                return true;
            }
            if seen.insert(*next) {
                queue.push(*next);
            }
        }
    }
    false
}

/// Fold a branch condition to its comparison: follows `!`, assignments and
/// casts, and reports the operator with polarity applied (a negated `==`
/// becomes `!=`).
fn comparison_of(index: &FnIndex<'_>, cond: &Operand) -> Option<(String, Operand, Operand)> {
    let mut op = cond.clone();
    let mut negated = false;
    for _ in 0..MAX_HOPS {
        let Operand::Var(v) = op else { return None };
        match index.instrs.get(&v)? {
            Instruction::UnaryOp { op: tok, src, .. } if tok == "!" => {
                negated = !negated;
                op = src.clone();
            }
            Instruction::BinaryOp {
                op: tok, lhs, rhs, ..
            } if is_equality(tok) || is_inequality(tok) => {
                let folded = if negated {
                    if is_equality(tok) {
                        "!=".to_string()
                    } else {
                        "==".to_string()
                    }
                } else {
                    tok.clone()
                };
                return Some((folded, lhs.clone(), rhs.clone()));
            }
            Instruction::Assign {
                src: Operand::Var(v2),
                ..
            }
            | Instruction::Cast {
                src: Operand::Var(v2),
                ..
            } => op = Operand::Var(*v2),
            _ => return None,
        }
    }
    None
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

fn side_of(index: &FnIndex<'_>, operand: &Operand, facts: &FactTable) -> Side {
    let Operand::Var(v) = operand else {
        return Side::Server;
    };
    if index.is_principal(*v, facts) {
        return Side::Principal;
    }
    // Owner before request: `filter(id=...)` makes the *record* derive from
    // request data too, but `record.owner_id` is still the record's owner
    // field. `owner_field_of` requires a call-result base, so a request-carried
    // `req.params.userId` does not qualify.
    if let Some(field) = index.owner_field_of(*v, facts) {
        return Side::Owner(field);
    }
    if index.param_derived(*v) {
        return Side::Request;
    }
    Side::Server
}

/// Prove that the record loaded into `loaded` is only used under an
/// ownership proof.
fn prove(
    index: &FnIndex<'_>,
    facts: &FactTable,
    operands: &[(Operand, Option<&str>)],
    loaded: &FxHashSet<VarId>,
    loaded_at: (BlockId, usize),
    doms: &FxHashMap<BlockId, FxHashSet<BlockId>>,
) -> Proof {
    // Scoped: the query itself carries the owner binding.
    for (op, _) in operands {
        if let Operand::Var(v) = op {
            if index.is_principal(*v, facts) {
                continue;
            }
            if index.scoped_owner(*v, facts).is_some() {
                return Proof::Proven;
            }
        }
    }

    let mut aliases: FxHashSet<VarId> = FxHashSet::default();
    for v in loaded {
        aliases.extend(index.alias_set(*v));
    }
    let uses = index.uses_of(&aliases, loaded_at);
    if uses.is_empty() {
        // The record is never read: nothing is exposed, so there is no
        // access-control claim to prove.
        return Proof::Proven;
    }

    let mut contradiction: Option<String> = None;
    for (guard, block) in &index.ir.blocks {
        let Terminator::Branch {
            cond,
            true_block,
            false_block,
        } = &block.terminator
        else {
            continue;
        };
        let Some((op, lhs, rhs)) = comparison_of(index, cond) else {
            continue;
        };
        let (ls, rs) = (side_of(index, &lhs, facts), side_of(index, &rhs, facts));
        let (owner, other_is_true) = match (&ls, &rs) {
            (Side::Owner(f), Side::Principal) | (Side::Owner(f), Side::Server) => {
                (f.clone(), is_inequality(&op))
            }
            (Side::Principal, Side::Owner(f)) | (Side::Server, Side::Owner(f)) => {
                (f.clone(), is_inequality(&op))
            }
            (Side::Owner(f), Side::Request) | (Side::Request, Side::Owner(f)) => {
                if contradiction.is_none()
                    && every_use_behind(
                        index,
                        doms,
                        *guard,
                        *true_block,
                        *false_block,
                        is_inequality(&op),
                        &uses,
                    )
                {
                    contradiction = Some(f.clone());
                }
                continue;
            }
            _ => continue,
        };
        let _ = owner;
        if every_use_behind(
            index,
            doms,
            *guard,
            *true_block,
            *false_block,
            other_is_true,
            &uses,
        ) {
            return Proof::Proven;
        }
    }
    match contradiction {
        Some(field) => Proof::AgainstRequest(field),
        None => Proof::None,
    }
}

fn every_use_behind(
    index: &FnIndex<'_>,
    doms: &FxHashMap<BlockId, FxHashSet<BlockId>>,
    guard: BlockId,
    true_block: BlockId,
    false_block: BlockId,
    other_is_true: bool,
    uses: &FxHashSet<BlockId>,
) -> bool {
    let (authorized, reject) = if other_is_true {
        (false_block, true_block)
    } else {
        (true_block, false_block)
    };
    if authorized == reject {
        return false;
    }
    uses.iter().all(|use_block| {
        // The guard's own reads are the check, not a use of the record.
        if *use_block == guard {
            return true;
        }
        if can_reach(index.ir, reject, *use_block) {
            return false;
        }
        authorized == *use_block
            || doms
                .get(use_block)
                .is_some_and(|d| d.contains(&guard) && d.contains(&authorized))
    })
}

/// The request-supplied key a finder call carries, when it has one.
fn request_key(
    index: &FnIndex<'_>,
    facts: &FactTable,
    operands: &[(Operand, Option<&str>)],
) -> Option<String> {
    for (op, name) in operands {
        if let Some(field) = name
            && facts.idor_keys.contains(*field)
            && let Operand::Var(v) = op
            && index.param_derived(*v)
            && !index.is_principal(*v, facts)
        {
            return Some((*field).to_string());
        }
        let Operand::Var(v) = op else { continue };
        if index.is_principal(*v, facts) {
            continue;
        }
        if let Some(field) = index.identity_key_of(*v, facts) {
            return Some(field);
        }
        if index.param_derived(*v) {
            return Some(
                index
                    .dotted
                    .get(v)
                    .cloned()
                    .or_else(|| FnIndex::bare_name(index.ir, *v))
                    .unwrap_or_else(|| "request value".to_string()),
            );
        }
    }
    None
}

/// Run the object-level authorization check over one function.
pub(crate) fn check(ir: &FunctionIR, facts: &FactTable) -> Vec<CheckerFinding> {
    if facts.idor_finder_sinks.is_empty() {
        return Vec::new();
    }
    let index = FnIndex::build(ir);
    let doms = dominators(ir);
    let mut out = Vec::new();
    for (bid, block) in &ir.blocks {
        for (idx, ins) in block.instructions.iter().enumerate() {
            let (call, operands, arguments) = match ins {
                Instruction::CallStatic {
                    func,
                    args,
                    arg_names,
                    ..
                } => {
                    let arguments: Vec<_> = args
                        .iter()
                        .enumerate()
                        .map(|(i, a)| (a.clone(), arg_names.get(i).map(String::as_str)))
                        .collect();
                    (last_segment(func), arguments.clone(), arguments)
                }
                Instruction::CallVirtual {
                    method,
                    receiver,
                    args,
                    arg_names,
                    ..
                } => {
                    let arguments: Vec<_> = args
                        .iter()
                        .enumerate()
                        .map(|(i, a)| (a.clone(), arg_names.get(i).map(String::as_str)))
                        .collect();
                    let mut ops = vec![(receiver.clone(), None)];
                    ops.extend(arguments.iter().cloned());
                    (last_segment(method), ops, arguments)
                }
                _ => continue,
            };
            if !facts.idor_finder_sinks.contains(call) {
                continue;
            }
            // The records this call produces: its result, plus every
            // argument object it writes through (`db.First(&u, id)` fills
            // `u` and returns a handle). Query payloads and request-derived
            // values are inputs, not records.
            let mut loaded: FxHashSet<VarId> = FxHashSet::default();
            if let Some(d) = ins.dest() {
                loaded.insert(d);
            }
            for (op, _) in &operands {
                if let Operand::Var(v) = op
                    && !index.param_derived(*v)
                    && !index.is_payload_object(*v, facts)
                {
                    loaded.insert(index.pointee_of(*v).unwrap_or(*v));
                }
            }
            if loaded.is_empty() {
                continue;
            }
            // Only explicit arguments are lookup keys. The receiver is the
            // table, collection or query handle the finder runs on - treating
            // it as the key made a slice accessor (`handlers.Last()`) and an
            // iterator search (`protocols.into_iter().find(..)`) read as
            // request-keyed object loads.
            let Some(key) = request_key(&index, facts, &arguments) else {
                continue;
            };
            let finding = match prove(&index, facts, &operands, &loaded, (*bid, idx), &doms) {
                Proof::None => Some((
                    UNPROVEN,
                    format!(
                        "`{call}` loads a record keyed by request data (`{key}`) with no \
                         ownership proof: scope the query to the caller or check the \
                         record's owner before using it."
                    ),
                )),
                Proof::AgainstRequest(field) => Some((
                    CONTRADICTED,
                    format!(
                        "`{call}` checks `{field}` against another request value: the caller \
                         controls both sides, so the check does not bind the record to the \
                         authenticated principal."
                    ),
                )),
                Proof::Proven => None,
            };
            if let Some((rule, message)) = finding {
                out.push(CheckerFinding {
                    function: ir.name.clone(),
                    rule: rule.to_string(),
                    message,
                    params: Vec::new(),
                    span: ir.instr_span(ins),
                    severity: "medium".to_string(),
                    provenance: Provenance::Spec,
                });
            }
        }
    }
    out
}
