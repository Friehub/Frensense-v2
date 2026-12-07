// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use crate::ir::function::*;
use crate::ir::lowering::LoweringContext;
use crate::ir::lowering::lvalue::LValue;
use tree_sitter::Node;

impl<'a> LoweringContext<'a> {
    /// Compound part of an assignment node's operator: `*=` → `*`, `+=` → `+`.
    ///
    /// Languages spell compound assignment as an anonymous token between the
    /// lhs/rhs fields (`alloc *= 2` in C, `x += 1` in Python/Rust/Go/JS).
    /// Lowering it as a plain `=` silently drops the read-modify-write and
    /// const-folds the variable to the RHS literal - e.g. `alloc *= 2` became
    /// `alloc = 2`, shrinking malloc capacities and firing false overflows.
    /// Returns `None` for plain assignment (`=`, `:=`) or no operator token,
    /// which keep the plain-store lowering.
    fn compound_operator(&self, node: Node) -> Option<String> {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.is_named() || self.spec.is_comment(child.kind()) {
                continue;
            }
            let text = self.source[child.start_byte()..child.end_byte()].trim();
            if text.is_empty() {
                continue;
            }
            if text == "=" || text == ":=" {
                return None;
            }
            let stripped = text.strip_suffix('=')?;
            if stripped.is_empty() || stripped == ":" {
                return None;
            }
            return Some(stripped.to_string());
        }
        None
    }

    /// `a, b` on the left of `=` / `:=`: a list of two or more targets.
    pub(super) fn is_multi_target(&self, node: Node) -> bool {
        self.spec.is_multi_target_node(node.kind()) && node.named_child_count() > 1
    }

    /// Bind `rhs` to one plain-variable target of a multi-target list; `_` is
    /// skipped. The value is a tuple element, not the whole right side, so no
    /// constant survives it.
    pub(super) fn bind_target(&mut self, target: Node, rhs: Operand) {
        if self.source[target.start_byte()..target.end_byte()].trim() == "_" {
            return;
        }
        if let Some(LValue::Variable(dest)) = self.visit_lvalue(target) {
            self.mark_declared(dest);
            self.ir.push_instruction(
                self.current_block,
                Instruction::Assign {
                    dest,
                    src: rhs.clone(),
                },
            );
            self.forget_const(dest);
        }
    }

    /// Bind `rhs` to every plain-variable element of a multi-target list.
    ///
    /// Used when the right side is a single value known to be a tuple - a call
    /// whose result unpacks, a `divmod(a, b)` - so any element may carry the
    /// taint. A right side that *is* a literal tuple binds element by element
    /// instead (see [`Self::tuple_elements`]).
    pub(super) fn bind_each_target(&mut self, list: Node, rhs: Operand) {
        let mut cursor = list.walk();
        let targets: Vec<Node> = list.named_children(&mut cursor).collect();
        for target in targets {
            self.bind_target(target, rhs.clone());
        }
    }

    /// One operand standing for a whole tuple value: its elements joined, so
    /// taint from any element survives.
    ///
    /// The IR has one value per variable, not a tuple type, so a tuple that
    /// crosses a boundary - `return a, b`, `a, b = f()` - is lowered as the
    /// join of its parts. A plain `!=`-style join is not available on values,
    /// and the concat operator already propagates taint from every operand,
    /// which is exactly the may-taint reading of "one of these elements".
    /// Returning the last element alone (the previous behaviour) dropped the
    /// taint of the others: `return request.args["q"], "x"` unpacked into a
    /// query string went unreported.
    pub(super) fn join_tuple_elements(&mut self, list: Node, node: Node) -> Option<Operand> {
        if !self.spec.is_multi_target_node(list.kind()) {
            return None;
        }
        let mut cursor = list.walk();
        let values: Vec<Node> = list.named_children(&mut cursor).collect();
        if values.len() < 2 {
            return None;
        }
        let mut joined: Option<Operand> = None;
        for value in values {
            let op = self.visit_node(value).unwrap_or(Operand::Unknown);
            joined = Some(match joined {
                None => op,
                Some(lhs) => {
                    let tmp = self.new_temp(node);
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::BinaryOp {
                            dest: tmp,
                            op: "concat".to_string(),
                            lhs,
                            rhs: op,
                        },
                    );
                    Operand::Var(tmp)
                }
            });
        }
        joined
    }

    /// The elements of a literal tuple on the right of a multi-target
    /// assignment, when the arity matches the left side.
    ///
    /// `a, b = q, "x"` lowers each element to its own target. Binding the
    /// whole right side to every target instead made both names read the last
    /// element (`"x"`), so `a` never carried `q` and the query below it went
    /// unreported (measured on the Python tuple-unpack reproductions).
    pub(super) fn tuple_elements<'t>(
        &self,
        list: Node<'t>,
        right: Node<'t>,
    ) -> Option<Vec<Node<'t>>> {
        if !self.spec.is_multi_target_node(right.kind())
            && !self.is_destructuring_pattern(right.kind())
        {
            return None;
        }
        let mut lc = list.walk();
        let targets = list.named_children(&mut lc).count();
        let mut rc = right.walk();
        let values: Vec<Node> = right.named_children(&mut rc).collect();
        (values.len() == targets && targets > 1).then_some(values)
    }

    /// Value stored by a field or element assignment.
    ///
    /// For a plain assignment this is `rhs`. For a compound assignment
    /// (`op` is `Some`) it first loads the current value with the
    /// instruction `load(cur)` builds, then returns the temporary holding
    /// `cur <op> rhs`.
    fn compound_store_value(
        &mut self,
        node: Node,
        op: Option<&str>,
        rhs: Operand,
        load: impl FnOnce(VarId) -> Instruction,
    ) -> Operand {
        let Some(op) = op else {
            return rhs;
        };
        let (_, tmp) = self.read_modify(node, op, rhs, load);
        Operand::Var(tmp)
    }

    /// Loads the current value with `load(cur)`, then defines a temporary
    /// holding `cur <op> rhs`. Returns `(cur, result)`.
    ///
    /// The one lowering of a read-modify-write on a field or element: both
    /// compound assignment (`o.f += 2`) and update expressions (`o.f++`,
    /// which also needs `cur` for the postfix value) go through it.
    pub(super) fn read_modify(
        &mut self,
        node: Node,
        op: &str,
        rhs: Operand,
        load: impl FnOnce(VarId) -> Instruction,
    ) -> (VarId, VarId) {
        let cur = self.new_temp(node);
        self.ir.push_instruction(self.current_block, load(cur));
        let tmp = self.new_temp(node);
        self.ir.push_instruction(
            self.current_block,
            Instruction::BinaryOp {
                dest: tmp,
                op: op.to_string(),
                lhs: Operand::Var(cur),
                rhs,
            },
        );
        (cur, tmp)
    }

    /// Lowers an assignment `lhs = rhs`; the field names of the two sides come from the language spec's role for the node.
    ///
    /// A variable target becomes an `Assign`, a field target a `StoreField` and an element target a `StoreElement`. A compound operator (`+=`, `*=`) lowers as a read-modify-write: a `BinaryOp` of the target and the right side, then the store. A multi-target left side (`a, b = f()`) binds the right side to every plain-variable target.
    ///
    /// Returns the assigned variable when the target is a plain variable (so `a = b = c` and `if (!(p = malloc(n)))` see the variable), the right-hand operand for a multi-target assignment, and `None` for a field or element target.
    pub(crate) fn visit_assignment(
        &mut self,
        node: Node,
        lhs_field: &str,
        rhs_field: &str,
    ) -> Option<Operand> {
        // Some grammars wrap the target and/or value in a list node: Go's
        // `assignment_statement` gives `expression_list` for both sides, so
        // `q = v` reached `visit_lvalue(expression_list)` (role Other) and the
        // store was dropped entirely - taint assigned inside an `if`/loop
        // body never reached the variable read after the join. Unwrap the
        // single-target form the same way declarations already do
        // (`short_var_declaration` was unaffected, which is why its binding
        // survived while plain assignment did not).
        let left_node = self
            .spec
            .unwrap_declarator_node(node.child_by_field_name(lhs_field)?);
        let right_node = self
            .spec
            .unwrap_declarator_node(node.child_by_field_name(rhs_field)?);

        let compound = self.compound_operator(node);

        // A literal tuple on the right of a multi-target assignment
        // (`a, b = q, "x"`): each target takes its own element.
        if compound.is_none()
            && self.is_multi_target(left_node)
            && let Some(values) = self.tuple_elements(left_node, right_node)
        {
            let mut cursor = left_node.walk();
            let targets: Vec<Node> = left_node.named_children(&mut cursor).collect();
            let mut last = None;
            for (target, value) in targets.into_iter().zip(values) {
                let op = self.visit_node(value).unwrap_or(Operand::Unknown);
                self.bind_target(target, op.clone());
                last = Some(op);
            }
            return last;
        }

        let rhs_op = self.visit_node(right_node).unwrap_or(Operand::Unknown);

        // A pattern target (`({ a } = rhs)`, `[a, b] = rhs`) is not a
        // variable, field or element: each name binds to a load off the
        // value, exactly as the declaration form (`const { a } = rhs`) does.
        // Without this the target had no lvalue, so no store was emitted and
        // every name read an undefined variable afterwards.
        if compound.is_none()
            && self.is_destructuring_pattern(left_node.kind())
            && let Operand::Var(base) = rhs_op.clone()
        {
            self.bind_pattern(left_node, base);
            return Some(rhs_op);
        }

        // Multi-target form (`body, err := f(x)`, `a, b = g()`): the call's
        // result is a tuple, and any element of it can carry the taint. The
        // single-target path below saw an `expression_list` lvalue and
        // dropped the binding, so every Go `v, err :=` and Python tuple
        // unpack lost its value flow.
        if compound.is_none() && self.is_multi_target(left_node) {
            self.bind_each_target(left_node, rhs_op.clone());
            return Some(rhs_op);
        }
        let lval = self.visit_lvalue(left_node);
        // The value of an assignment expression is the assigned variable:
        // `if (!(p = malloc(n)))`, `while ((c = next()) != EOF)`,
        // `a = b = c`. It used to be Unknown, so a condition over an
        // assignment hid its operand and null-guard proofs never matched
        // (the leak check reported the failed-allocation path as a leak).
        let result = match &lval {
            Some(LValue::Variable(dest)) => Some(Operand::Var(*dest)),
            _ => None,
        };

        match lval {
            Some(LValue::Variable(dest)) => match &compound {
                Some(op) => {
                    // dest = dest <op> rhs
                    let tmp = self.new_temp(node);
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::BinaryOp {
                            dest: tmp,
                            op: op.clone(),
                            lhs: Operand::Var(dest),
                            rhs: rhs_op,
                        },
                    );
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::Assign {
                            dest,
                            src: Operand::Var(tmp),
                        },
                    );
                    self.forget_const(dest);
                }
                None => {
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::Assign {
                            dest,
                            src: rhs_op.clone(),
                        },
                    );
                    self.record_const(dest, right_node, &rhs_op);
                }
            },
            Some(LValue::Field { base, field }) => {
                let mem_in = self.memory_var;
                let src = self.compound_store_value(node, compound.as_deref(), rhs_op, |cur| {
                    Instruction::LoadField {
                        dest: cur,
                        mem_in,
                        base,
                        field: field.clone(),
                    }
                });
                self.store_field(base, field, src, Some((node.start_byte(), node.end_byte())));
            }
            Some(LValue::Element { base, index }) => {
                let mem_in = self.memory_var;
                let src = self.compound_store_value(node, compound.as_deref(), rhs_op, |cur| {
                    Instruction::LoadElement {
                        dest: cur,
                        mem_in,
                        base,
                        index: index.clone(),
                    }
                });
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::StoreElement {
                        mem_out: self.memory_var,
                        mem_in: self.memory_var,
                        base,
                        index,
                        src,
                    },
                );
            }
            None => {}
        }
        result
    }
}
