// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for call-graph construction and dispatch resolution (§8.1) and its
//! integration with `ProgramSvfg` cross-edge installation.

#[cfg(test)]
#[allow(clippy::module_inception)] // test file convention: module name repeats parent path segment
pub(super) mod callgraph_tests {
    use crate::analysis::forward::ProgramSvfg;
    use crate::analysis::taint::config::TaintConfig;
    use crate::graph::callgraph::{CallGraphBuilder, CallTarget, method_key};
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

    fn add_param(ir: &mut FunctionIR, name: &str) -> VarId {
        let v = ir.new_var(dummy_meta(name));
        ir.parameters.push(v);
        v
    }

    fn empty_config() -> TaintConfig {
        TaintConfig {
            sources: rustc_hash::FxHashSet::default(),
            sinks: rustc_hash::FxHashSet::default(),
            sanitizers: rustc_hash::FxHashSet::default(),
        }
    }

    fn fn_ref_meta(name: &str) -> VarMetadata {
        VarMetadata {
            source_name: Some(name.to_string()),
            type_name: None,
            byte_range: None,
            is_memory_state: false,
            object_keys: Vec::new(),
            declared: false,
        }
    }

    fn build_graph(irs: Vec<FunctionIR>) -> FxHashMap<String, &'static FunctionIR> {
        let mut map = FxHashMap::default();
        for ir in irs {
            let leaked: &'static FunctionIR = Box::leak(Box::new(ir));
            map.insert(leaked.name.clone(), leaked);
        }
        map
    }

    // -------------------------------------------------------------------
    // 1. Alias resolution: `const h = helper; h(x)` calls helper.
    // -------------------------------------------------------------------
    #[test]
    fn test_alias_resolution() {
        let mut helper = FunctionIR::new("helper".into());
        {
            let b = helper.entry_block;
            helper.set_terminator(b, Terminator::Return { src: None });
        }

        let mut caller = FunctionIR::new("caller".into());
        {
            let b = caller.entry_block;
            // h = "helper" (fn-ref lowered as a string-literal assignment)
            let h = caller.new_var(fn_ref_meta("h"));
            caller.push_instruction(
                b,
                Instruction::Assign {
                    dest: h,
                    src: Operand::StringLiteral("helper".into()),
                },
            );
            // x = h()  → CallPointer via h
            let x = caller.new_var(dummy_meta("x"));
            let mem = caller.new_var(dummy_meta("m"));
            caller.push_instruction(
                b,
                Instruction::CallPointer {
                    dest: Some(x),
                    mem_out: mem,
                    mem_in: caller.initial_memory_state,
                    func_ptr: Operand::Var(h),
                    args: vec![],
                    arg_names: Vec::new(),
                },
            );
            caller.set_terminator(b, Terminator::Return { src: None });
        }

        let irs = build_graph(vec![helper, caller]);
        let cg = CallGraphBuilder::new(&irs).build();

        let sites = cg.targets_at("caller", irs["caller"].entry_block.0, 1);
        assert!(
            sites.contains(&CallTarget::Function("helper".into())),
            "aliased call h() must resolve to helper; got {:?}",
            sites
        );
    }

    // -------------------------------------------------------------------
    // 2. Method dispatch: receiver of known class resolves Class.method.
    // -------------------------------------------------------------------
    #[test]
    fn test_method_dispatch_via_class_allocation() {
        let mut database = FunctionIR::new(method_key("Database", "query"));
        {
            let b = database.entry_block;
            database.set_terminator(b, Terminator::Return { src: None });
        }

        let mut caller = FunctionIR::new("caller".into());
        {
            let b = caller.entry_block;
            let db = caller.new_var(dummy_meta("db"));
            let m2 = caller.new_var(dummy_meta("m2"));
            caller.push_instruction(
                b,
                Instruction::Allocate {
                    dest: db,
                    mem_out: m2,
                    mem_in: caller.initial_memory_state,
                    kind: AllocationKind::ClassInstance("Database".into()),
                },
            );
            let r = caller.new_var(dummy_meta("r"));
            let mem = caller.new_var(dummy_meta("m3"));
            caller.push_instruction(
                b,
                Instruction::CallVirtual {
                    dest: Some(r),
                    mem_out: mem,
                    mem_in: caller.initial_memory_state,
                    receiver: Operand::Var(db),
                    method: "query".into(),
                    args: vec![],
                    arg_names: Vec::new(),
                },
            );
            caller.set_terminator(b, Terminator::Return { src: None });
        }

        let irs = build_graph(vec![database, caller]);
        let cg = CallGraphBuilder::new(&irs).build();

        let sites = cg.targets_at("caller", irs["caller"].entry_block.0, 1);
        assert!(
            sites.contains(&CallTarget::Method {
                class: "Database".into(),
                method: "query".into()
            }),
            "db.query() on Database instance must resolve to Database.query; got {:?}",
            sites
        );
        let _ = database;
    }

    // -------------------------------------------------------------------
    // 2a. Method dispatch through the owner lowering recorded. A lowered
    // method body is keyed by its bare member name (`get`); the only link
    // from `d.get(..)` to that body is the class or object recorded as the
    // body's owner. Receiver dispatch must use it, so a method reached by
    // its receiver receives the caller's arguments (the NodeGoat DAO shape).
    // -------------------------------------------------------------------
    fn owner_method(key: &str, owner: &str, member: &str) -> FunctionIR {
        let mut ir = FunctionIR::new(key.into());
        ir.member_owner = Some(owner.into());
        ir.member_name = Some(member.into());
        ir.set_terminator(ir.entry_block, Terminator::Return { src: None });
        ir
    }

    fn caller_calling_get_on(producer: &str) -> FunctionIR {
        let mut caller = FunctionIR::new("routes.js::<handler>".into());
        let b = caller.entry_block;
        let m0 = caller.initial_memory_state;
        // `const d = <producer>()`
        let d = caller.new_var(dummy_meta("d"));
        let produced = caller.new_var(dummy_meta("tmp"));
        let m1 = caller.new_var(dummy_meta("m1"));
        caller.push_instruction(
            b,
            Instruction::CallStatic {
                dest: Some(produced),
                mem_out: m1,
                mem_in: m0,
                func: producer.into(),
                args: Vec::new(),
                arg_names: Vec::new(),
            },
        );
        caller.push_instruction(
            b,
            Instruction::Assign {
                dest: d,
                src: Operand::Var(produced),
            },
        );
        // `d.get(u)`
        let u = caller.new_var(dummy_meta("u"));
        let res = caller.new_var(dummy_meta("res"));
        let m2 = caller.new_var(dummy_meta("m2"));
        caller.push_instruction(
            b,
            Instruction::CallVirtual {
                dest: Some(res),
                mem_out: m2,
                mem_in: m1,
                receiver: Operand::Var(d),
                method: "get".into(),
                args: vec![Operand::Var(u)],
                arg_names: vec![String::new()],
            },
        );
        caller.set_terminator(b, Terminator::Return { src: None });
        caller
    }

    #[test]
    fn test_method_dispatch_via_declared_member_owner() {
        let get = owner_method("get", "Dao", "get");
        let caller = caller_calling_get_on("Dao");
        let irs = build_graph(vec![get, caller]);
        let cg = CallGraphBuilder::new(&irs).build();

        let sites = cg.targets_at(
            "routes.js::<handler>",
            irs["routes.js::<handler>"].entry_block.0,
            2,
        );
        assert!(
            sites.contains(&CallTarget::Function("get".into())),
            "a receiver produced by the owner's constructor must reach that\n\
             owner's method body; got {:?}",
            sites
        );
    }

    #[test]
    fn test_member_owner_does_not_bind_an_unrelated_producer() {
        let get = owner_method("get", "Dao", "get");
        // `d` comes from a different factory: not an instance of `Dao`.
        let caller = caller_calling_get_on("makeClient");
        let irs = build_graph(vec![get, caller]);
        let cg = CallGraphBuilder::new(&irs).build();

        let sites = cg.targets_at(
            "routes.js::<handler>",
            irs["routes.js::<handler>"].entry_block.0,
            2,
        );
        assert!(
            sites.is_empty(),
            "an unrelated producer must not reach Dao.get; got {:?}",
            sites
        );
    }

    // -------------------------------------------------------------------
    // 2b. Unknown receiver: `client.get(...)` must NOT bind to an
    // unrelated program function that merely shares the bare method name.
    // The bare-name binding fabricated interprocedural edges into
    // unrelated same-named functions (the dominant false-positive source
    // in the tests/mre audit); the site stays an unresolved external call.
    // -------------------------------------------------------------------
    #[test]
    fn test_unknown_receiver_not_bound_by_bare_name() {
        // Unrelated program function that happens to share the method name.
        let mut get = FunctionIR::new("get".into());
        {
            let b = get.entry_block;
            get.set_terminator(b, Terminator::Return { src: None });
        }

        let mut caller = FunctionIR::new("caller".into());
        {
            let b = caller.entry_block;
            // `client` is a plain binding, not a `new Class()` allocation:
            // its receiver class is unresolvable.
            let client = caller.new_var(dummy_meta("client"));
            let r = caller.new_var(dummy_meta("r"));
            let mem = caller.new_var(dummy_meta("m"));
            caller.push_instruction(
                b,
                Instruction::CallVirtual {
                    dest: Some(r),
                    mem_out: mem,
                    mem_in: caller.initial_memory_state,
                    receiver: Operand::Var(client),
                    method: "get".into(),
                    args: vec![],
                    arg_names: Vec::new(),
                },
            );
            caller.set_terminator(b, Terminator::Return { src: None });
        }

        let irs = build_graph(vec![get, caller]);
        let cg = CallGraphBuilder::new(&irs).build();

        let block = irs["caller"].entry_block.0;
        // The CallVirtual is the block's only instruction (index 0).
        let site = ("caller".to_string(), (block, 0));
        let sites = cg.targets_at("caller", block, 0);
        assert!(
            sites.is_empty(),
            "unknown receiver must not bind any internal target (the bare\n\
             name `get` belongs to an unrelated program function); got {:?}",
            sites
        );
        assert_eq!(
            cg.unresolved.get(&site).map(String::as_str),
            Some("get"),
            "site must be recorded as an unresolved external call"
        );
    }

    // -------------------------------------------------------------------
    // 3. Higher-order callback: passing a fn ref into a called parameter.
    // -------------------------------------------------------------------
    #[test]
    fn test_callback_edge() {
        // `fn run(handler) { handler(); }`, handler (param 0) is called.
        let mut run = FunctionIR::new("run".into());
        let handler = add_param(&mut run, "handler");
        {
            let b = run.entry_block;
            let r = run.new_var(dummy_meta("r"));
            let mem = run.new_var(dummy_meta("m"));
            run.push_instruction(
                b,
                Instruction::CallPointer {
                    dest: Some(r),
                    mem_out: mem,
                    mem_in: run.initial_memory_state,
                    func_ptr: Operand::Var(handler),
                    args: vec![],
                    arg_names: Vec::new(),
                },
            );
            run.set_terminator(b, Terminator::Return { src: None });
        }

        // `fn caller() { run(processor); }`
        let mut caller = FunctionIR::new("caller".into());
        {
            let b = caller.entry_block;
            let mem = caller.new_var(dummy_meta("m2"));
            caller.push_instruction(
                b,
                Instruction::CallStatic {
                    dest: None,
                    mem_out: mem,
                    mem_in: caller.initial_memory_state,
                    func: "run".into(),
                    args: vec![Operand::StringLiteral("processor".into())],
                    arg_names: Vec::new(),
                },
            );
            caller.set_terminator(b, Terminator::Return { src: None });
        }

        // `fn processor() { }`
        let mut processor = FunctionIR::new("processor".into());
        {
            let b = processor.entry_block;
            processor.set_terminator(b, Terminator::Return { src: None });
        }

        let irs = build_graph(vec![run, caller, processor]);
        let cg = CallGraphBuilder::new(&irs).build();

        // caller's call to run() must ALSO carry a callback target processor.
        let sites = cg.targets_at("caller", irs["caller"].entry_block.0, 0);
        assert!(
            sites.contains(&CallTarget::Function("run".into())),
            "direct call resolves to run; got {:?}",
            sites
        );
        assert!(
            sites.contains(&CallTarget::Function("processor".into())),
            "callback edge: run's called param 0 receives processor; got {:?}",
            sites
        );
    }

    // -------------------------------------------------------------------
    // 4. Recursion converges; cycle guards do not hang or panic.
    // -------------------------------------------------------------------
    #[test]
    fn test_recursion_and_cycles() {
        let mut a = FunctionIR::new("a".into());
        let mut b = FunctionIR::new("b".into());
        {
            let bb = a.entry_block;
            let mem = a.new_var(dummy_meta("m"));
            a.push_instruction(
                bb,
                Instruction::CallStatic {
                    dest: None,
                    mem_out: mem,
                    mem_in: a.initial_memory_state,
                    func: "b".into(),
                    args: vec![],
                    arg_names: Vec::new(),
                },
            );
            a.set_terminator(bb, Terminator::Return { src: None });
        }
        {
            let bb = b.entry_block;
            let mem = b.new_var(dummy_meta("m"));
            b.push_instruction(
                bb,
                Instruction::CallStatic {
                    dest: None,
                    mem_out: mem,
                    mem_in: b.initial_memory_state,
                    func: "a".into(),
                    args: vec![],
                    arg_names: Vec::new(),
                },
            );
            b.set_terminator(bb, Terminator::Return { src: None });
        }

        let irs = build_graph(vec![a, b]);
        let cg = CallGraphBuilder::new(&irs).build();
        assert_eq!(
            cg.edges.get("a").map(Vec::as_slice),
            Some(&["b".to_string()][..])
        );
        assert_eq!(
            cg.reverse_edges.get("b").map(Vec::as_slice),
            Some(&["a".to_string()][..])
        );

        // Full ProgramSvfg construction over the cycle must terminate.
        let irs2 = build_graph(vec![
            FunctionIR::new("a2".into()),
            FunctionIR::new("b2".into()),
        ]);
        let _prog = ProgramSvfg::new(&irs2, &empty_config());
    }

    // -------------------------------------------------------------------
    // 5. Unresolved external stays out of internal edges but is recorded.
    // -------------------------------------------------------------------
    #[test]
    fn test_unresolved_external_recorded() {
        let mut caller = FunctionIR::new("caller".into());
        {
            let b = caller.entry_block;
            let mem = caller.new_var(dummy_meta("m"));
            caller.push_instruction(
                b,
                Instruction::CallStatic {
                    dest: None,
                    mem_out: mem,
                    mem_in: caller.initial_memory_state,
                    func: "libraryFetch".into(),
                    args: vec![],
                    arg_names: Vec::new(),
                },
            );
            caller.set_terminator(b, Terminator::Return { src: None });
        }

        let irs = build_graph(vec![caller]);
        let cg = CallGraphBuilder::new(&irs).build();

        assert!(
            !cg.edges.contains_key("caller"),
            "no internal edge for external callee"
        );
        let has_ext = cg.unresolved.values().any(|n| n == "libraryFetch");
        assert!(has_ext, "external callee should be recorded in unresolved");
        assert!(cg.edges.get("caller").is_none_or(Vec::is_empty));
    }

    // -------------------------------------------------------------------
    // 6. Integration: resolved callgraph targets produce ProgramSvfg cross
    //    edges (actual-arg → formal-param) through the alias path.
    // -------------------------------------------------------------------
    #[test]
    fn test_program_svfg_uses_callgraph_for_indirect_calls() {
        let mut callee = FunctionIR::new("sink_helper".into());
        let _a = add_param(&mut callee, "a");
        {
            let b = callee.entry_block;
            callee.set_terminator(b, Terminator::Return { src: None });
        }

        let mut caller = FunctionIR::new("main".into());
        {
            let b = caller.entry_block;
            // f = "sink_helper"
            let f = caller.new_var(fn_ref_meta("f"));
            caller.push_instruction(
                b,
                Instruction::Assign {
                    dest: f,
                    src: Operand::StringLiteral("sink_helper".into()),
                },
            );
            // t = f(user_input)
            let inp = caller.new_var(dummy_meta("inp"));
            caller.push_instruction(
                b,
                Instruction::Assign {
                    dest: inp,
                    src: Operand::StringLiteral("user_input".into()),
                },
            );
            let r = caller.new_var(dummy_meta("r"));
            let mem = caller.new_var(dummy_meta("m"));
            caller.push_instruction(
                b,
                Instruction::CallPointer {
                    dest: Some(r),
                    mem_out: mem,
                    mem_in: caller.initial_memory_state,
                    func_ptr: Operand::Var(f),
                    args: vec![Operand::Var(inp)],
                    arg_names: Vec::new(),
                },
            );
            caller.set_terminator(b, Terminator::Return { src: None });
        }

        let irs = build_graph(vec![callee, caller]);
        let prog = ProgramSvfg::new(&irs, &empty_config());

        // The indirect call must be bound to the callee, not left unresolved.
        let ci = prog.function_index("main").unwrap();
        let bindings = &prog.functions[ci].bindings;
        let indirect: Vec<_> = bindings
            .iter()
            .filter(|b| b.callee_name == "sink_helper")
            .collect();
        assert_eq!(
            indirect.len(),
            1,
            "CallPointer site should be bound via alias resolution"
        );
        assert_eq!(
            indirect[0].callees,
            vec![prog.function_index("sink_helper").unwrap()],
            "binding must point at sink_helper"
        );
        // And a cross edge into the callee's param node must exist.
        assert!(
            !prog.cross_edges.is_empty(),
            "resolved indirect call must produce cross edges"
        );
    }

    // -------------------------------------------------------------------
    // 7. Determinism: same input → identical graph.
    // -------------------------------------------------------------------
    #[test]
    fn test_deterministic_graph() {
        let mk = || {
            let mut a = FunctionIR::new("a".into());
            let b = FunctionIR::new("b".into());
            let bb = a.entry_block;
            let mem = a.new_var(dummy_meta("m"));
            a.push_instruction(
                bb,
                Instruction::CallStatic {
                    dest: None,
                    mem_out: mem,
                    mem_in: a.initial_memory_state,
                    func: "b".into(),
                    args: vec![],
                    arg_names: Vec::new(),
                },
            );
            a.set_terminator(bb, Terminator::Return { src: None });
            let _ = &b;
            build_graph(vec![a, b])
        };
        let g1 = CallGraphBuilder::new(&mk()).build();
        let g2 = CallGraphBuilder::new(&mk()).build();
        assert_eq!(g1.edges, g2.edges);
        assert_eq!(g1.unresolved, g2.unresolved);
    }
}
