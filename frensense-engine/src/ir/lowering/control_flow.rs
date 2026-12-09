// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use crate::ir::function::*;
use crate::ir::lowering::const_eval::{match_arm_body, match_arm_pattern};
use crate::ir::lowering::lvalue::LValue;
use crate::ir::lowering::{LoopTarget, LoweringContext};
use rustc_hash::FxHashMap;
use tree_sitter::Node;

impl<'a> LoweringContext<'a> {
    /// Lowers a loop into a header block, a body block and an exit block.
    ///
    /// The header evaluates the condition (the first child that is not a statement, block, declarator, update or initializer; unknown if there is none) and branches to the body or the exit. The body jumps back to the header unless it already ended. `break` and `continue` target the exit and the header while the body is lowered. Always returns `None`; afterwards lowering continues in the exit block.
    pub(crate) fn visit_loop(&mut self, node: Node) -> Option<Operand> {
        // Find condition and body children by grammar convention.
        let mut cursor = node.walk();
        let children: Vec<Node> = node
            .children(&mut cursor)
            .filter(|c| c.is_named())
            .collect();

        // Heuristic across grammars: the last named child that is a
        // statement/block is the body; the condition is the operand
        // expression just before it (for `for` loops this is coarse,
        // acceptable: the condition only affects branch pruning).
        let body = children
            .iter()
            .rev()
            .find(|c| {
                let k = c.kind();
                self.spec.is_block_or_statement(k)
            })
            .copied();
        let cond = children
            .iter()
            .find(|c| {
                let k = c.kind();
                self.spec.is_loop_condition_node(k)
            })
            .copied();

        // For `for x in iterable` / `for x of iterable` loops the spec
        // exposes both the binding and the iterable as separate named fields.
        // The iterable must be visited in the header block so that taint from
        // the iterable expression (e.g. a Flask source call) can flow into
        // the loop variable and from there into any container the body builds.
        let for_in = self.spec.for_loop_iterable(node);

        let loop_header = self.ir.new_block();
        let loop_body = self.ir.new_block();
        let loop_exit = self.ir.new_block();
        // The body may assign a variable that was constant on entry (and may
        // run zero times), so no constant survives the loop unless the body
        // never touches it.
        let const_before = self.const_snapshot();

        // A preceding `break`/`return` already terminated this block.
        self.jump_if_open(loop_header);

        // Header (Evaluate Condition)
        self.current_block = loop_header;

        // For `for x in iterable:` / `for x of iterable`: visit the iterable
        // first to emit its IR (and capture taint), then assign the result to
        // the loop variable binding so the SVFG carries the taint edge.
        if let Some((binding, iterable)) = for_in {
            let iter_op = self.visit_node(iterable).unwrap_or(Operand::Unknown);
            // Assign the iterable's value to the loop variable so that any
            // read of the loop variable has a taint path back to the iterable.
            if let Some(LValue::Variable(dest)) = self.visit_lvalue(binding) {
                self.mark_declared(dest);
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::Assign { dest, src: iter_op },
                );
                self.forget_const(dest);
            }
        }

        let cond_op = if for_in.is_some() {
            Operand::Unknown
        } else {
            cond.and_then(|c| self.visit_node(c))
                .unwrap_or(Operand::Unknown)
        };
        self.ir.set_terminator(
            self.current_block,
            Terminator::Branch {
                cond: cond_op,
                true_block: loop_body,
                false_block: loop_exit,
            },
        );
        self.ir.add_edge(self.current_block, loop_body);
        self.ir.add_edge(self.current_block, loop_exit);

        self.loop_stack.push(LoopTarget {
            break_target: loop_exit,
            continue_target: Some(loop_header),
        });

        // Body
        self.current_block = loop_body;
        self.env.push(FxHashMap::default());
        if let Some(body) = body {
            self.visit_node(body);
        }
        // A body ending in `break`/`continue`/`return` owns its edge.
        self.jump_if_open(loop_header);
        self.env.pop();
        self.loop_stack.pop();

        self.const_join(&const_before);
        self.current_block = loop_exit;
        None
    }

    /// `switch (expr) { case v: ... default: ... }` lowers to a condition
    /// chain: each `expr == v` dispatches to its case body, and an unmatched
    /// value falls to `default` (or the merge when there is none). Case
    /// bodies fall through to the next body in source order, matching C/JS
    /// semantics; `break` jumps to the merge. The condition is evaluated
    /// once, in the dispatch block.
    pub(crate) fn visit_switch(&mut self, node: Node) -> Option<Operand> {
        let mut cursor = node.walk();
        let children: Vec<Node> = node
            .children(&mut cursor)
            .filter(|c| c.is_named())
            .collect();

        let is_body = |k: &str| self.spec.is_body_node(k);
        let body = node
            .child_by_field_name("body")
            .or_else(|| children.iter().copied().find(|c| is_body(c.kind())));
        let cond_node = node
            .child_by_field_name("condition")
            .or_else(|| children.iter().copied().find(|c| !is_body(c.kind())));

        // Clause layout: `case_statement` (C), `switch_case`/`switch_default`
        // (JS/TS). The value node (absent on `default`) is the first named
        // child that is not itself a statement.
        let mut clauses: Vec<(Option<Node>, Vec<Node>)> = Vec::new();
        if let Some(body) = body {
            let mut body_cursor = body.walk();
            for clause in body.named_children(&mut body_cursor) {
                let kind = clause.kind();
                if !self.spec.is_case_clause(kind) {
                    continue;
                }
                let mut clause_cursor = clause.walk();
                let kids: Vec<Node> = clause.named_children(&mut clause_cursor).collect();
                let value_pos = kids.iter().position(|n| {
                    let k = n.kind();
                    !self.spec.is_statement_node(k)
                });
                let value = value_pos.map(|i| kids[i]);
                let stmts: Vec<Node> = kids
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| Some(*i) != value_pos)
                    .map(|(_, n)| *n)
                    .collect();
                clauses.push((value, stmts));
            }
        }
        if clauses.is_empty() {
            // Not a recognized switch shape: keep the coarse generic walk.
            return self.visit_children_generic(node);
        }

        // Case bodies may assign any variable; nothing stays constant across
        // the dispatch unless every case agrees.
        let const_before = self.const_snapshot();

        let cond_op = cond_node
            .and_then(|c| self.visit_node(c))
            .unwrap_or(Operand::Unknown);

        let merge_block = self.ir.new_block();
        let bodies: Vec<BlockId> = clauses.iter().map(|_| self.ir.new_block()).collect();
        let default_idx = clauses.iter().position(|(v, _)| v.is_none());
        let value_idx: Vec<usize> = (0..clauses.len())
            .filter(|&i| clauses[i].0.is_some())
            .collect();

        self.loop_stack.push(LoopTarget {
            break_target: merge_block,
            continue_target: None,
        });
        self.env.push(FxHashMap::default());

        // Condition chain: entries[0] is the dispatch block that just
        // evaluated `expr`; later entries are fresh blocks.
        let mut entries: Vec<BlockId> = Vec::with_capacity(value_idx.len());
        for n in 0..value_idx.len() {
            entries.push(if n == 0 {
                self.current_block
            } else {
                self.ir.new_block()
            });
        }
        for (n, &ci) in value_idx.iter().enumerate() {
            let entry = entries[n];
            let false_next = if n + 1 < value_idx.len() {
                entries[n + 1]
            } else if let Some(d) = default_idx {
                bodies[d]
            } else {
                merge_block
            };
            self.current_block = entry;
            let value_op = clauses[ci]
                .0
                .and_then(|v| self.visit_node(v))
                .unwrap_or(Operand::Unknown);
            let eq = self.new_temp(node);
            self.ir.push_instruction(
                entry,
                Instruction::BinaryOp {
                    dest: eq,
                    op: "==".to_string(),
                    lhs: cond_op.clone(),
                    rhs: value_op,
                },
            );
            self.ir.set_terminator(
                entry,
                Terminator::Branch {
                    cond: Operand::Var(eq),
                    true_block: bodies[ci],
                    false_block: false_next,
                },
            );
            self.ir.add_edge(entry, bodies[ci]);
            self.ir.add_edge(entry, false_next);
        }
        // A switch with only `default` (or no condition) always takes it.
        if value_idx.is_empty()
            && let Some(d) = default_idx
        {
            self.jump_if_open(bodies[d]);
        }

        // Case bodies, in source order: each falls through to the next.
        for (i, (_, stmts)) in clauses.iter().enumerate() {
            self.current_block = bodies[i];
            for stmt in stmts {
                self.visit_node(*stmt);
            }
            let fall = if i + 1 < clauses.len() {
                bodies[i + 1]
            } else {
                merge_block
            };
            self.jump_if_open(fall);
        }

        self.env.pop();
        self.loop_stack.pop();
        self.const_join(&const_before);
        self.current_block = merge_block;
        None
    }

    /// Lowers a ternary expression without branching: the condition and both arms are evaluated in the current block.
    ///
    /// When both arms are variables, a fresh variable is assigned both of them, so it may hold either. When only one arm is a variable, that variable is the result. A node that does not have exactly three named children is lowered by walking its children. Because no branch is created, a guard inside an arm does not constrain the other arm.
    pub(crate) fn visit_ternary_straight_line(&mut self, node: Node) -> Option<Operand> {
        let mut cursor = node.walk();
        let children: Vec<Node> = node
            .children(&mut cursor)
            .filter(|c| c.is_named() && !self.spec.is_comment(c.kind()))
            .collect();
        // JS grammar: [condition, consequence, alternative]
        if children.len() != 3 {
            // Malformed ternary: fall through to generic child walk.
            return self.visit_children_generic(node);
        }

        // Condition and both arms evaluated in the current block.
        // Side effects in the condition/arms still lower to their
        // instructions; only control-flow precision is lost.
        let const_before = self.const_snapshot();
        let _ = self.visit_node(children[0]).unwrap_or(Operand::Unknown);
        let true_val = self.visit_node(children[1]);
        let false_val = self.visit_node(children[2]);

        // Merge: prefer a fresh var assigned from the first var-valued
        // arm (preserves one def site for SVFG edges). A literal arm
        // carries no taint, so the var arm dominates the may-analysis.
        let result = match (true_val, false_val) {
            (Some(Operand::Var(tv)), Some(Operand::Var(fv))) => {
                let dest = self.new_temp(node);
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::Assign {
                        dest,
                        src: Operand::Var(tv),
                    },
                );
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::Assign {
                        dest,
                        src: Operand::Var(fv),
                    },
                );
                // Two arms merge into one variable: its value is not fixed.
                self.forget_const(dest);
                Some(Operand::Var(dest))
            }
            // One arm is a var, other is a constant: the var survives;
            // only the tainted arm matters for alerts.
            (Some(Operand::Var(v)), Some(_)) | (Some(_), Some(Operand::Var(v))) => {
                Some(Operand::Var(v))
            }
            (Some(v), None) | (None, Some(v)) => Some(v),
            (None, None) => None,
            // Both constants: fold to the first, neither carries taint.
            (a, b) => a.or(b),
        };
        // Only one arm executes at runtime, so a value set by exactly one of
        // them is not constant after the expression.
        self.const_join(&const_before);
        result
    }

    /// Lowers a ternary conditional expression as a real branch.
    ///
    /// The condition block branches to a true block and a false block, each of which assigns its arm's value to one shared fresh variable and jumps to a merge block; the SSA pass later turns the two assignments into a phi. Which of the three children is the condition comes from the language spec. Nodes with fewer than three named children are lowered by walking their children. Returns the shared variable.
    pub(crate) fn visit_conditional(&mut self, node: Node) -> Option<Operand> {
        let mut cursor = node.walk();
        let children: Vec<Node> = node
            .children(&mut cursor)
            .filter(|c| c.is_named())
            .collect();
        if children.len() < 3 {
            // Degenerate: fall through the generic child walk.
            return self.visit_children_generic(node);
        }
        let cond_idx = self.spec.ternary_cond_index().min(children.len() - 1);
        let cond_node = children[cond_idx];
        let (then_node, else_node) = if cond_idx == 0 {
            // JS/C layout: [cond, then, else].
            (children[1], children[2])
        } else {
            // Python layout: [then, cond, else].
            (children[0], children[2])
        };

        let cond_op = self.visit_node(cond_node).unwrap_or(Operand::Unknown);
        let const_before = self.const_snapshot();

        let dest = self.new_temp(node);

        let true_block = self.ir.new_block();
        let false_block = self.ir.new_block();
        let merge_block = self.ir.new_block();
        self.ir.set_terminator(
            self.current_block,
            Terminator::Branch {
                cond: cond_op,
                true_block,
                false_block,
            },
        );
        self.ir.add_edge(self.current_block, true_block);
        self.ir.add_edge(self.current_block, false_block);

        // Then arm: bind the merge var.
        self.env.push(FxHashMap::default());
        self.current_block = true_block;
        let then_op = self.visit_node(then_node).unwrap_or(Operand::Unknown);
        self.ir.push_instruction(
            self.current_block,
            Instruction::Assign { dest, src: then_op },
        );
        self.ir
            .set_terminator(self.current_block, Terminator::Jump(merge_block));
        self.ir.add_edge(self.current_block, merge_block);
        self.env.pop();

        // Else arm: bind the same merge var.
        self.env.push(FxHashMap::default());
        self.current_block = false_block;
        let else_op = self.visit_node(else_node).unwrap_or(Operand::Unknown);
        self.ir.push_instruction(
            self.current_block,
            Instruction::Assign { dest, src: else_op },
        );
        self.ir
            .set_terminator(self.current_block, Terminator::Jump(merge_block));
        self.ir.add_edge(self.current_block, merge_block);
        self.env.pop();

        // The two arms merge into `dest`, whose value is whichever arm ran.
        self.forget_const(dest);
        self.const_join(&const_before);

        self.current_block = merge_block;
        Some(Operand::Var(dest))
    }

    /// Pop a branch-arm scope and hoist its *new* bindings into the
    /// enclosing scope. Python/JS/C give assignments function scope, not
    /// block scope: a name first bound inside an `if`/`else` arm must
    /// survive to the merge so the SSA pass can place a phi for it.
    /// Names already present in an enclosing scope are left alone (the
    /// arm reused the same VarId, and the phi is driven by the def sites).
    fn hoist_arm_scope(env: &mut Vec<FxHashMap<String, VarId>>) {
        let arm = match env.pop() {
            Some(m) => m,
            None => return,
        };
        if let Some(parent) = env.last_mut() {
            for (name, var) in arm {
                parent.entry(name).or_insert(var);
            }
        }
    }

    /// C preprocessor conditionals (`#if` / `#ifdef` / `#elif` / `#else`).
    ///
    /// The alternatives of one chain are mutually exclusive build
    /// configurations, never statements that all run. Lowering them as
    /// sequential code put three `realloc` calls in a row in redis's
    /// `ztryrealloc_usable_internal` (one per `#ifdef` branch) and reported
    /// the first as leaked. Each alternative becomes an arm of an
    /// unknown-condition branch that rejoins after the chain, so every
    /// configuration is analysed as its own path and a `return` inside one
    /// ends only that path. An `#ifdef` without `#else` forks against "not
    /// compiled".
    pub(crate) fn visit_preproc_conditional(&mut self, node: Node) -> Option<Operand> {
        let mut cursor = node.walk();
        let skip: Vec<usize> = ["name", "condition", "alternative"]
            .iter()
            .filter_map(|f| node.child_by_field_name(f).map(|n| n.id()))
            .collect();
        let body: Vec<Node> = node
            .children(&mut cursor)
            .filter(|c| c.is_named() && !skip.contains(&c.id()) && !self.spec.is_comment(c.kind()))
            .collect();

        // `#else` is not a fork of its own: it is the false arm's body.
        if self.spec.is_preproc_else(node.kind()) {
            for child in body {
                self.visit_node(child);
            }
            return None;
        }

        let alt_node = node.child_by_field_name("alternative");
        // The alternatives are exclusive configurations: a variable assigned
        // in one is not constant after the chain.
        let const_before = self.const_snapshot();
        let true_block = self.ir.new_block();
        let false_block = self.ir.new_block();
        let merge_block = self.ir.new_block();
        let false_target = if alt_node.is_some() {
            false_block
        } else {
            merge_block
        };
        self.ir.set_terminator(
            self.current_block,
            Terminator::Branch {
                cond: Operand::Unknown,
                true_block,
                false_block: false_target,
            },
        );
        self.ir.add_edge(self.current_block, true_block);
        self.ir.add_edge(self.current_block, false_target);

        self.env.push(FxHashMap::default());
        self.current_block = true_block;
        for child in body {
            self.visit_node(child);
        }
        self.close_arm(merge_block);
        Self::hoist_arm_scope(&mut self.env);

        if let Some(alt) = alt_node {
            self.env.push(FxHashMap::default());
            self.current_block = false_block;
            self.visit_node(alt);
            self.close_arm(merge_block);
            Self::hoist_arm_scope(&mut self.env);
        }

        self.const_join(&const_before);
        self.current_block = merge_block;
        None
    }

    /// Jump the current block to `merge` unless it already ended in a
    /// terminator (`return`, `goto`, ...).
    fn close_arm(&mut self, merge: BlockId) {
        self.jump_if_open(merge);
    }

    /// Lowers an `if`, and branch-role kinds whose name contains `switch` other than `switch_statement` (which has its own visitor): optional initializer, condition, consequence and alternative, joined at a merge block.
    ///
    /// When the condition is a known constant, only the arm that is taken is lowered, with no branch (not for `switch`). A `switch` pushes a `break` target for the merge block while its body is lowered. Always returns `None`.
    pub(crate) fn visit_branch(&mut self, node: Node) -> Option<Operand> {
        let mut cursor = node.walk();
        let children: Vec<Node> = node
            .children(&mut cursor)
            .filter(|c| c.is_named())
            .collect();

        // Grammar fields first (every language we ship names these), so an
        // `if` initializer is never mistaken for the condition and a
        // grammar without an explicit `else_clause` node still finds its
        // alternative. Go is the concrete case: `if v := get(); v != "" {...}
        // else {...}` has an `initializer` field (`v := get()`) that the old
        // first-child heuristic lowered as the condition - leaving the real
        // `v != ""` comparison and the whole `else` arm unlowered, so taint
        // assigned in the `else` arm (and the join) vanished.
        let init_node = node.child_by_field_name("initializer");
        let cond_node = node.child_by_field_name("condition").or_else(|| {
            children
                .iter()
                .find(|c| {
                    let k = c.kind();
                    self.spec.is_branch_condition_node(k) && !self.spec.is_else_clause(k)
                })
                .copied()
        });
        let cons_node = node.child_by_field_name("consequence").or_else(|| {
            children
                .iter()
                .find(|c| {
                    let k = c.kind();
                    self.spec.is_block_or_statement(k)
                })
                .copied()
        });
        let alt_node = node.child_by_field_name("alternative").or_else(|| {
            children
                .iter()
                .find(|c| self.spec.is_else_clause(c.kind()))
                .copied()
        });

        // An initializer runs on the fall-through path before the test; its
        // bindings must be visible to the condition and both arms.
        if let Some(init) = init_node {
            self.visit_node(init);
        }

        // Go-style switches lower here as a branch; C/JS `switch` goes to
        // `visit_switch`. An unlabeled `break` inside such a branch must
        // exit the switch (jump to the merge), not the enclosing loop.
        let is_switch = self.spec.is_switch_like_node(node.kind());

        // A condition whose value is fixed before the program runs selects
        // exactly one arm. Lowering the unreachable arm anyway puts its
        // assignments into the join, and the backward walk then reports taint
        // no execution can reach:
        //
        //     bar = "This should never happen"
        //     if 'should' in bar:   bar = param   # dead, but merged into bar
        //
        // The condition expression is pure by construction when its value is
        // known (a literal, a variable bound to one, or an operator over
        // those), so skipping its lowering loses no side effect. The taken
        // arm is lowered inline: it is the only path, so its bindings are not
        // a join and stay constant.
        if !is_switch && let Some(truth) = cond_node.and_then(|c| self.const_truth(c)) {
            let taken = if truth { cons_node } else { alt_node };
            if let Some(arm) = taken {
                self.env.push(FxHashMap::default());
                self.visit_node(arm);
                Self::hoist_arm_scope(&mut self.env);
            }
            return None;
        }

        let true_block = self.ir.new_block();
        let false_block = self.ir.new_block();
        let merge_block = self.ir.new_block();

        let false_target = if alt_node.is_some() {
            false_block
        } else {
            merge_block
        };

        // A short-circuit condition is branched per operand, so a null test
        // inside it stays an edge (`if (ok || (p = malloc(n)) == 0) return;`).
        let const_before = match cond_node.filter(|c| self.short_circuit_parts(*c).is_some()) {
            Some(cond) => {
                self.branch_on_expr(cond, true_block, false_target);
                self.const_snapshot()
            }
            None => {
                let cond_op = cond_node
                    .and_then(|c| self.visit_node(c))
                    .unwrap_or(Operand::Unknown);
                let const_before = self.const_snapshot();
                self.ir.set_terminator(
                    self.current_block,
                    Terminator::Branch {
                        cond: cond_op,
                        true_block,
                        false_block: false_target,
                    },
                );
                self.ir.add_edge(self.current_block, true_block);
                self.ir.add_edge(self.current_block, false_target);
                const_before
            }
        };

        if is_switch {
            self.loop_stack.push(LoopTarget {
                break_target: merge_block,
                continue_target: None,
            });
        }

        // True Branch
        self.env.push(FxHashMap::default());
        self.current_block = true_block;
        if let Some(cons) = cons_node {
            self.visit_node(cons);
        }
        self.jump_if_open(merge_block);
        Self::hoist_arm_scope(&mut self.env);

        // False Branch
        if let Some(alt) = alt_node {
            self.env.push(FxHashMap::default());
            self.current_block = false_block;
            self.visit_node(alt);
            self.jump_if_open(merge_block);
            Self::hoist_arm_scope(&mut self.env);
        }

        if is_switch {
            self.loop_stack.pop();
        }

        // Either arm may have assigned a variable, so a value is constant
        // after the merge only if both paths left it alone.
        self.const_join(&const_before);

        self.current_block = merge_block;
        None
    }

    /// `try` / `except` / `finally` lower as one straight-line region: every
    /// body executes in source order. No constant survives it either - the
    /// `try` body may be abandoned by an exception, and a handler may never
    /// run - so the region is wrapped in a const join.
    pub(crate) fn visit_try(&mut self, node: Node) -> Option<Operand> {
        let const_before = self.const_snapshot();
        let out = self.visit_children_generic(node);
        self.const_join(&const_before);
        out
    }

    /// Lowers a `return`: sets the current block's terminator to `Return`, carrying the value of the first non-comment child (none for a bare return). Returns `None`.
    pub(crate) fn visit_return(&mut self, node: Node) -> Option<Operand> {
        let mut cursor = node.walk();
        let value: Option<Operand> = node
            .named_children(&mut cursor)
            .find(|c| !self.spec.is_comment(c.kind()))
            .and_then(|c| {
                // `return a, b` returns a tuple and the caller unpacks it, so
                // any element may carry taint (`a, b = get()`). The join is
                // the may-taint reading of "one of these elements".
                self.join_tuple_elements(c, node)
                    .or_else(|| self.visit_node(c))
            });
        self.ir
            .set_terminator(self.current_block, Terminator::Return { src: value });
        None
    }

    /// Lowers a `goto`: jumps from the current block (when it has no terminator yet) to the block for the named label, then continues in a fresh unreachable block. Returns `None`.
    pub(crate) fn visit_goto(&mut self, node: Node) -> Option<Operand> {
        let label_name = node
            .child_by_field_name("label")
            .or_else(|| {
                let mut c = node.walk();
                node.named_children(&mut c)
                    .find(|n| self.spec.is_jump_target_name(n.kind()))
            })
            .map(|n| self.source[n.start_byte()..n.end_byte()].trim().to_string());

        if let Some(name) = label_name {
            let target_block = self.get_or_create_label_block(&name);
            self.jump_to(target_block);
        }
        None
    }

    /// An unlabeled `break` leaves the innermost loop or switch. Labeled
    /// `break label;` keeps the generic walk: labels lower as goto targets,
    /// not break targets.
    pub(crate) fn visit_break(&mut self, node: Node) -> Option<Operand> {
        if has_break_label(node, self.spec) {
            return None;
        }
        let target = self.loop_stack.last().map(|t| t.break_target)?;
        self.jump_to(target);
        None
    }

    /// An unlabeled `continue` jumps to the innermost loop header, skipping
    /// the rest of the body. Switches on the stack contribute no continue
    /// target, so a `continue` inside a switch still reaches the loop.
    pub(crate) fn visit_continue(&mut self, node: Node) -> Option<Operand> {
        if has_break_label(node, self.spec) {
            return None;
        }
        let target = self
            .loop_stack
            .iter()
            .rev()
            .find_map(|t| t.continue_target)?;
        self.jump_to(target);
        None
    }

    /// Ends the current block with a jump to `target`, unless an earlier
    /// `break`/`continue`/`return` already terminated it (that statement owns
    /// the edge).
    fn jump_if_open(&mut self, target: BlockId) {
        if self
            .ir
            .blocks
            .get(&self.current_block)
            .is_none_or(|b| matches!(b.terminator, Terminator::None))
        {
            self.ir
                .set_terminator(self.current_block, Terminator::Jump(target));
            self.ir.add_edge(self.current_block, target);
        }
    }

    /// Terminate the current block with a jump to `target`, then move to a
    /// fresh block so any following statements lower as unreachable code.
    fn jump_to(&mut self, target: BlockId) {
        self.jump_if_open(target);
        self.current_block = self.ir.new_block();
    }

    /// Lowers a labeled statement: jumps to the label's block (when the current block has no terminator yet), continues lowering there, and lowers the labelled statement into it. Returns `None`.
    pub(crate) fn visit_labeled_statement(&mut self, node: Node) -> Option<Operand> {
        let label_name = node
            .child_by_field_name("label")
            .or_else(|| {
                let mut c = node.walk();
                node.named_children(&mut c)
                    .find(|n| self.spec.is_jump_target_name(n.kind()))
            })
            .map(|n| self.source[n.start_byte()..n.end_byte()].trim().to_string());

        if let Some(name) = label_name {
            let label_block = self.get_or_create_label_block(&name);
            self.jump_if_open(label_block);
            self.current_block = label_block;
        }

        let inner_stmt = node.child_by_field_name("statement").or_else(|| {
            let mut c = node.walk();
            // A comment between the label and its statement
            // (`cleanup: /* ... */ *out = p;`) is the first named child
            // after the label; picking it dropped the statement entirely.
            node.named_children(&mut c).find(|n| {
                !self.spec.is_jump_target_name(n.kind()) && !self.spec.is_comment(n.kind())
            })
        });

        if let Some(stmt) = inner_stmt {
            self.visit_node(stmt);
        }
        None
    }

    /// Lowers a `match` or `switch` into a dispatch chain, one block per arm and a merge block.
    ///
    /// Each arm is selected by a branch on an opaque temporary, not by a comparison against the scrutinee; the arm pattern is bound to the scrutinee inside its block. Each arm's value is assigned to one shared fresh variable, which is returned. For a `match_statement` over a known constant, only the selected arm is lowered. A node with no recognisable arms is lowered by walking its children.
    pub(crate) fn visit_match(&mut self, node: Node) -> Option<Operand> {
        let mut cursor = node.walk();
        let children: Vec<Node> = node
            .children(&mut cursor)
            .filter(|c| c.is_named())
            .collect();

        let value_node = node
            .child_by_field_name("value")
            .or_else(|| node.child_by_field_name("subject"))
            .or_else(|| {
                children
                    .iter()
                    .copied()
                    .find(|c| !self.spec.is_containment_node(c.kind()))
            });

        let scrutinee_op = value_node
            .and_then(|v| self.visit_node(v))
            .unwrap_or(Operand::Unknown);

        let body_node = node.child_by_field_name("body").or_else(|| {
            children
                .iter()
                .copied()
                .find(|c| self.spec.is_containment_node(c.kind()))
        });

        let mut arms = Vec::new();
        if let Some(body) = body_node {
            let mut bc = body.walk();
            for arm in body.children(&mut bc) {
                if !arm.is_named() {
                    continue;
                }
                let kind = arm.kind();
                if self.spec.is_case_alternative(kind) {
                    arms.push(arm);
                }
            }
        }
        if arms.is_empty() {
            return self.visit_children_generic(node);
        }

        // A Python `match` on a value fixed before the program runs executes
        // exactly one arm. Lowering every arm merged an unreachable tainted
        // arm into the name read after the `match`; see `const_eval`.
        // Restricted to the statement form: an expression-shaped `match`
        // (Rust) produces a value its caller consumes, which the pruned path
        // does not synthesise.
        if self.spec.is_match_statement(node.kind())
            && let Some(subject) = value_node.and_then(|v| self.const_value(v))
            && let Some(selected) = self.select_const_arm(&arms, &subject)
        {
            if let Some(arm) = selected {
                self.env.push(FxHashMap::default());
                if let Some(body) = match_arm_body(arms[arm]) {
                    self.visit_node(body);
                }
                Self::hoist_arm_scope(&mut self.env);
            }
            return None;
        }

        let const_before = self.const_snapshot();
        let dispatch_block = self.current_block;
        let merge_block = self.ir.new_block();
        let dest = self.new_temp(node);

        let arm_blocks: Vec<BlockId> = arms.iter().map(|_| self.ir.new_block()).collect();

        let mut cur_dispatch = dispatch_block;
        for (i, &arm_blk) in arm_blocks.iter().enumerate() {
            let next_dispatch = if i + 1 < arm_blocks.len() {
                self.ir.new_block()
            } else {
                merge_block
            };

            let arm_cond = self.new_temp(arms[i]);
            self.ir.set_terminator(
                cur_dispatch,
                Terminator::Branch {
                    cond: Operand::Var(arm_cond),
                    true_block: arm_blk,
                    false_block: next_dispatch,
                },
            );
            self.ir.add_edge(cur_dispatch, arm_blk);
            self.ir.add_edge(cur_dispatch, next_dispatch);
            cur_dispatch = next_dispatch;
        }

        for (i, arm) in arms.iter().enumerate() {
            self.current_block = arm_blocks[i];
            self.env.push(FxHashMap::default());

            if let Some(pat) = match_arm_pattern(*arm, self.spec) {
                self.bind_match_pattern(pat, &scrutinee_op);
            }

            if let Some(body) = match_arm_body(*arm)
                && let Some(res_op) = self.visit_node(body)
            {
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::Assign { dest, src: res_op },
                );
            }

            self.jump_if_open(merge_block);

            // Python case blocks are function-scoped: a name first bound in
            // one arm is visible after the `match`, exactly like an `if` arm.
            // Popping the scope dropped those bindings, so a later read of the
            // arm-assigned variable resolved to a fresh unknown var and a
            // reachable tainted arm stopped feeding the sink.
            Self::hoist_arm_scope(&mut self.env);
        }

        // An arm may have assigned a variable; only values every arm left
        // alone (or set to the same literal) survive the join.
        self.const_join(&const_before);

        self.current_block = merge_block;
        Some(Operand::Var(dest))
    }

    fn bind_match_pattern(&mut self, pat: Node, scrutinee_op: &Operand) {
        let kind = pat.kind();
        match kind {
            kind if self.spec.is_binding_pattern(kind) => {
                let name = self.source[pat.start_byte()..pat.end_byte()]
                    .trim()
                    .to_string();
                if !name.is_empty()
                    && name != "_"
                    && !name.chars().next().is_some_and(|c| c.is_uppercase())
                {
                    let var = self.ir.new_var(VarMetadata {
                        source_name: Some(name.clone()),
                        type_name: None,
                        byte_range: Some((pat.start_byte(), pat.end_byte())),
                        is_memory_state: false,
                        object_keys: Vec::new(),
                        declared: true,
                    });
                    self.env.last_mut().unwrap().insert(name, var);
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::Assign {
                            dest: var,
                            src: scrutinee_op.clone(),
                        },
                    );
                }
            }
            kind if self.spec.is_structured_pattern(kind) => {
                let type_node = pat.child_by_field_name("type");
                let mut c = pat.walk();
                for child in pat.children(&mut c) {
                    if child.is_named() && Some(child) != type_node {
                        self.bind_match_pattern(child, scrutinee_op);
                    }
                }
            }
            _ => {
                let mut c = pat.walk();
                for child in pat.children(&mut c) {
                    if child.is_named() {
                        self.bind_match_pattern(child, scrutinee_op);
                    }
                }
            }
        }
    }
}

/// True for `break label;` / `continue label;` - the optional label is a
/// named `statement_identifier`/`identifier` child (never present in C).
fn has_break_label(node: Node, spec: &dyn frensense_lang::spec::LanguageSpec) -> bool {
    if node.child_by_field_name("label").is_some() {
        return true;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|n| spec.is_jump_target_name(n.kind()))
}
