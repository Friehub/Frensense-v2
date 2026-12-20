// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Shared authentication-guard recognition used by route coverage, the
//! authorization checker and IDOR suppression.

use rustc_hash::FxHashSet;

use crate::analysis::taint::facts::FactTable;
use crate::ir::control::DomSets;
use crate::ir::function::{BlockId, FunctionIR, Instruction, Operand, Terminator, VarId};

use super::predicates::{receiver_call_path, var_member_path};

/// Does a variable's dotted path name an authenticated principal?
pub(crate) fn var_is_principal(ir: &FunctionIR, facts: &FactTable, var: VarId) -> bool {
    let path = var_member_path(ir, var, 0);
    !path.is_empty() && facts.auth_guard_path_matches(&path)
}

/// Does the branch condition derive (through unary/binary/assign/await/field
/// chains) from an auth-vocabulary call or principal field path?
pub(crate) fn cond_derives_from_auth_call(
    ir: &FunctionIR,
    cond: &Operand,
    facts: &FactTable,
) -> bool {
    let Operand::Var(start) = cond else {
        return false;
    };
    let mut work = vec![*start];
    let mut seen = FxHashSet::default();
    while let Some(v) = work.pop() {
        if !seen.insert(v) || seen.len() > 64 {
            continue;
        }
        if var_is_principal(ir, facts, v) {
            return true;
        }
        let Some(instr) = ir.def_instruction(v) else {
            continue;
        };
        match instr {
            Instruction::CallStatic { func, dest, .. }
                if *dest == Some(v) && facts.auth_guard_path_matches(func) =>
            {
                return true;
            }
            Instruction::CallVirtual {
                method,
                receiver,
                dest,
                ..
            } if *dest == Some(v) => {
                let path = receiver_call_path(ir, receiver, method);
                if facts.auth_guard_path_matches(&path) {
                    return true;
                }
            }
            Instruction::UnaryOp { dest, src, .. } if *dest == v => push_var(&mut work, src),
            Instruction::BinaryOp { dest, lhs, rhs, .. } if *dest == v => {
                push_var(&mut work, lhs);
                push_var(&mut work, rhs);
            }
            Instruction::Assign { dest, src } if *dest == v => push_var(&mut work, src),
            Instruction::Cast { dest, src, .. } if *dest == v => push_var(&mut work, src),
            Instruction::Await { dest, promise, .. } if *dest == v => push_var(&mut work, promise),
            Instruction::LoadField { dest, base, .. } if *dest == v => {
                work.push(*base);
            }
            Instruction::LoadElement { dest, base, .. } if *dest == v => {
                work.push(*base);
            }
            _ => {}
        }
    }
    false
}

fn push_var(work: &mut Vec<VarId>, op: &Operand) {
    if let Operand::Var(v) = op {
        work.push(*v);
    }
}

/// Can `start` reach a Return/Throw without ever entering `avoid`?
pub(crate) fn exit_reachable_avoiding(ir: &FunctionIR, start: BlockId, avoid: BlockId) -> bool {
    if start == avoid {
        return false;
    }
    let mut stack = vec![start];
    let mut seen = FxHashSet::default();
    while let Some(b) = stack.pop() {
        if b == avoid || !seen.insert(b) {
            continue;
        }
        let Some(block) = ir.blocks.get(&b) else {
            continue;
        };
        match &block.terminator {
            Terminator::Return { .. } | Terminator::Throw { .. } => return true,
            Terminator::Jump(t) => stack.push(*t),
            Terminator::Branch {
                true_block,
                false_block,
                ..
            } => {
                stack.push(*true_block);
                stack.push(*false_block);
            }
            Terminator::Switch {
                cases,
                default_block,
                ..
            } => {
                for (_, t) in cases {
                    stack.push(*t);
                }
                stack.push(*default_block);
            }
            _ => {}
        }
    }
    false
}

/// Is `target` reachable from `start` through the CFG?
pub(crate) fn block_reaches(ir: &FunctionIR, start: BlockId, target: BlockId) -> bool {
    if start == target {
        return true;
    }
    let mut stack = vec![start];
    let mut seen = FxHashSet::default();
    while let Some(b) = stack.pop() {
        if !seen.insert(b) {
            continue;
        }
        let Some(block) = ir.blocks.get(&b) else {
            continue;
        };
        match &block.terminator {
            Terminator::Jump(t) => {
                if *t == target {
                    return true;
                }
                stack.push(*t);
            }
            Terminator::Branch {
                true_block,
                false_block,
                ..
            } => {
                for t in [*true_block, *false_block] {
                    if t == target {
                        return true;
                    }
                    stack.push(t);
                }
            }
            Terminator::Switch {
                cases,
                default_block,
                ..
            } => {
                for (_, t) in cases {
                    if *t == target {
                        return true;
                    }
                    stack.push(*t);
                }
                if *default_block == target {
                    return true;
                }
                stack.push(*default_block);
            }
            _ => {}
        }
    }
    false
}

/// Does a dominating auth-conditioned branch reject (exit avoiding
/// `action`) while the other arm can still reach the action?
pub(crate) fn auth_branch_guards_action(
    ir: &FunctionIR,
    facts: &FactTable,
    doms: &DomSets,
    action: BlockId,
) -> bool {
    let Some(action_doms) = doms.get(&action) else {
        return false;
    };
    for (bid, block) in &ir.blocks {
        let Terminator::Branch {
            cond,
            true_block,
            false_block,
        } = &block.terminator
        else {
            continue;
        };
        if *bid == action || !action_doms.contains(bid) {
            continue;
        }
        if !cond_derives_from_auth_call(ir, cond, facts) {
            continue;
        }
        let rejects_true = exit_reachable_avoiding(ir, *true_block, action)
            && block_reaches(ir, *false_block, action);
        let rejects_false = exit_reachable_avoiding(ir, *false_block, action)
            && block_reaches(ir, *true_block, action);
        if rejects_true || rejects_false {
            return true;
        }
    }
    false
}
