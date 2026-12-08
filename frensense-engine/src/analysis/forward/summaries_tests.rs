// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for interprocedural summary construction.
//!
//! Three properties carry the soundness of the suppression step, and each has
//! a test here: the stored summaries are a fixpoint (not a half-finished
//! pass), every member of a call-graph cycle is marked `partial`, and a cycle
//! member keeps the conservative pass-through edge at its call sites.

use crate::analysis::forward::ProgramSvfg;
use crate::analysis::taint::config::TaintConfig;
use crate::analysis::taint::facts::FactTable;
use crate::ir::function::*;
use rustc_hash::FxHashMap;

fn dummy_meta(name: &str) -> VarMetadata {
    VarMetadata {
        source_name: Some(name.to_string()),
        type_name: None,
        byte_range: None,
        is_memory_state: false,
        object_keys: Vec::new(),
        declared: false,
    }
}

fn mem_meta(name: &str) -> VarMetadata {
    VarMetadata {
        source_name: Some(name.to_string()),
        type_name: None,
        byte_range: None,
        is_memory_state: true,
        object_keys: Vec::new(),
        declared: false,
    }
}

fn config() -> TaintConfig {
    TaintConfig {
        sources: ["getSource".to_string()].into_iter().collect(),
        sinks: ["db.execute".to_string()].into_iter().collect(),
        sanitizers: ["escapeHtml".to_string()].into_iter().collect(),
    }
}

fn add_param(ir: &mut FunctionIR, name: &str) -> VarId {
    let var = ir.new_var(dummy_meta(name));
    ir.parameters.push(var);
    var
}

fn build_program(irs: Vec<FunctionIR>) -> ProgramSvfg<'static> {
    let map: FxHashMap<String, &'static FunctionIR> = irs
        .into_iter()
        .map(|ir| {
            let leaked: &'static FunctionIR = Box::leak(Box::new(ir));
            (leaked.name.clone(), leaked)
        })
        .collect();
    ProgramSvfg::new(&map, &config())
}

/// `let r = call(arg)` as a `CallStatic` with fresh memory state.
fn call(ir: &mut FunctionIR, block: BlockId, name: &str, arg: VarId) -> VarId {
    let dest = ir.new_var(dummy_meta("r"));
    let mem_in = ir.new_var(mem_meta("m"));
    let mem_out = ir.new_var(mem_meta("m"));
    ir.push_instruction(
        block,
        Instruction::CallStatic {
            dest: Some(dest),
            mem_out,
            mem_in,
            func: name.into(),
            args: vec![Operand::Var(arg)],
            arg_names: Vec::new(),
        },
    );
    dest
}

/// `fn name(x) { return callee(x) }`
fn return_call(ir: &mut FunctionIR, callee: &str) {
    let entry = ir.entry_block;
    let arg = add_param(ir, "x");
    let r = call(ir, entry, callee, arg);
    ir.set_terminator(
        entry,
        Terminator::Return {
            src: Some(Operand::Var(r)),
        },
    );
}

fn index_of(prog: &ProgramSvfg, name: &str) -> usize {
    prog.functions
        .iter()
        .position(|f| f.name == name)
        .unwrap_or_else(|| panic!("function {name} is not in the program"))
}

fn summary<'a>(
    prog: &'a ProgramSvfg<'_>,
    name: &str,
) -> &'a crate::analysis::forward::TaintSummary {
    prog.functions[index_of(prog, name)]
        .summary
        .as_ref()
        .unwrap_or_else(|| panic!("function {name} has no summary"))
}

fn position_in_order(prog: &ProgramSvfg, name: &str) -> usize {
    let fi = index_of(prog, name);
    prog.topological_order
        .iter()
        .position(|&f| f == fi)
        .expect("every function is ordered")
}

/// `fn a(x) { return b(x) }`
fn a() -> FunctionIR {
    let mut ir = FunctionIR::new("a".into());
    return_call(&mut ir, "b");
    ir
}

/// `fn b(x) { return c(x) }`
fn b() -> FunctionIR {
    let mut ir = FunctionIR::new("b".into());
    return_call(&mut ir, "c");
    ir
}

/// `fn c(x) { if (cond) { return x } else { return a(x) } }`: the base case,
/// and the way back to `a`.
fn c() -> FunctionIR {
    let mut ir = FunctionIR::new("c".into());
    let x = add_param(&mut ir, "x");
    let entry = ir.entry_block;
    let cond = ir.new_var(dummy_meta("cond"));
    ir.push_instruction(
        entry,
        Instruction::Assign {
            dest: cond,
            src: Operand::Var(x),
        },
    );
    let base = ir.new_block();
    let recurse = ir.new_block();
    ir.set_terminator(
        entry,
        Terminator::Branch {
            cond: Operand::Var(cond),
            true_block: base,
            false_block: recurse,
        },
    );
    ir.add_edge(entry, base);
    ir.add_edge(entry, recurse);
    ir.set_terminator(
        base,
        Terminator::Return {
            src: Some(Operand::Var(x)),
        },
    );
    let r = call(&mut ir, recurse, "a", x);
    ir.set_terminator(
        recurse,
        Terminator::Return {
            src: Some(Operand::Var(r)),
        },
    );
    ir
}

/// `fn leaf(z) { return z }`: outside every cycle.
fn leaf() -> FunctionIR {
    let mut ir = FunctionIR::new("leaf".into());
    let z = add_param(&mut ir, "z");
    let entry = ir.entry_block;
    ir.set_terminator(
        entry,
        Terminator::Return {
            src: Some(Operand::Var(z)),
        },
    );
    ir
}

/// The stored summaries are the result of a settled iteration: recomputing any
/// one of them from the others returns the same answer. A half-finished pass
/// fails this on whichever member it left behind.
#[test]
fn stored_summaries_are_a_fixpoint() {
    let prog = build_program(vec![a(), b(), c(), leaf()]);
    let facts = FactTable::default();

    for name in ["a", "b", "c", "leaf"] {
        let fi = index_of(&prog, name);
        let recomputed = prog.compute_one_summary(fi, &config(), &facts);
        assert_eq!(
            recomputed.param_taints_return,
            summary(&prog, name).param_taints_return,
            "recomputing `{name}` changed its summary, so the pass did not reach a fixpoint"
        );
    }
}

/// Every member of the cycle returns its argument on the terminating path
/// through `c`, and none of them is left at the value a single pass would give.
#[test]
fn cycle_members_carry_their_flow() {
    let prog = build_program(vec![a(), b(), c()]);
    for name in ["a", "b", "c"] {
        assert!(
            summary(&prog, name).taints_return(0),
            "`{name}` returns its argument through `c`'s base case"
        );
    }
}

/// A cycle member's summary is an under-approximation, so it is `partial` and
/// may not delete a pass-through edge. A function outside a cycle is complete.
#[test]
fn only_cycle_members_are_partial() {
    let prog = build_program(vec![a(), b(), c(), leaf()]);

    for name in ["a", "b", "c"] {
        assert!(
            summary(&prog, name).partial,
            "`{name}` is in the call-graph cycle"
        );
    }
    assert!(
        !summary(&prog, "leaf").partial,
        "`leaf` is not in a cycle, so its summary may delete pass-through edges"
    );
}

/// The conservative `arg → result` edge at a cycle member's call site must
/// survive: deleting it on the strength of a partial summary is exactly the
/// unsound step, because the walk can then no longer cross that call.
#[test]
fn cycle_members_keep_their_pass_through_edge() {
    let prog = build_program(vec![a(), b(), c()]);

    for name in ["a", "b", "c"] {
        let fi = index_of(&prog, name);
        let binding = prog.functions[fi]
            .bindings
            .first()
            .unwrap_or_else(|| panic!("`{name}` should call a sibling"));
        let arg = binding.args.first().expect("call has one argument").0;
        let ret = binding.ret_node.expect("call has a destination");
        assert!(
            prog.local_predecessors(fi, &ret).contains(&arg),
            "`{name}` lost the pass-through edge `{arg:?} -> {ret:?}` to a cycle member"
        );
    }
}

/// The component order is the one the summaries need: a callee's component is
/// always summarised before the component that calls it.
#[test]
fn components_are_ordered_callees_first() {
    let mut caller = FunctionIR::new("caller".into());
    let caller_entry = caller.entry_block;
    let arg = add_param(&mut caller, "v");
    let r = call(&mut caller, caller_entry, "middle", arg);
    caller.set_terminator(
        caller_entry,
        Terminator::Return {
            src: Some(Operand::Var(r)),
        },
    );

    let mut middle = FunctionIR::new("middle".into());
    let middle_entry = middle.entry_block;
    let arg2 = add_param(&mut middle, "v");
    let r2 = call(&mut middle, middle_entry, "leaf", arg2);
    middle.set_terminator(
        middle_entry,
        Terminator::Return {
            src: Some(Operand::Var(r2)),
        },
    );

    let prog = build_program(vec![caller, middle, leaf()]);
    assert!(position_in_order(&prog, "leaf") < position_in_order(&prog, "middle"));
    assert!(position_in_order(&prog, "middle") < position_in_order(&prog, "caller"));
}
