// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Methods split out of `expr.rs` to keep that module readable.

use super::*;

impl<'a> LoweringContext<'a> {
    /// Lowers a binary operation into a chain of `BinaryOp` instructions folded left to right over its operands.
    ///
    /// The operator is the first anonymous token among the node's children, recorded as written, except that `+` (or no token at all) is recorded as `concat`. A node with one operand passes that operand through; a node with none yields `Unknown`.
    ///
    /// # Panics
    ///
    /// Does not panic in practice: the one `unwrap` pops the only operand and is guarded by a length check.
    pub(crate) fn visit_binary_op(&mut self, node: Node) -> Option<Operand> {
        let mut operand_nodes: Vec<Node> = Vec::new();
        let mut operator: Option<String> = None;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if !child.is_named() {
                // The operator token (+, -, ||, ...) sits between
                // the operand children.
                let text = self.source[child.start_byte()..child.end_byte()].trim();
                if !text.is_empty() && operator.is_none() {
                    operator = Some(text.to_string());
                }
                continue;
            }
            if self.spec.is_comment(child.kind()) {
                continue;
            }
            operand_nodes.push(child);
        }
        let mut operands: Vec<Operand> = Vec::new();
        // `||` and `&&` are control flow, not arithmetic: an operand with a
        // side effect (a call, an assignment, a `++`) runs only when the
        // operator reaches it. Folding both eagerly put `malloc` on the path
        // that never calls it - `ok || (p = malloc(n)) == 0` reported a leak
        // that the source cannot have - and made a sanitizer inside
        // `a && sanitize(x)` look like it always ran.
        if let Some((op, lhs, rhs)) = self.short_circuit_parts(node) {
            return self.visit_short_circuit(node, &op, lhs, rhs);
        }
        for child in operand_nodes {
            if let Some(op) = self.visit_node(child) {
                operands.push(op);
            }
        }
        if operands.len() == 1 {
            // Degenerate single-operand form, pass through.
            return Some(operands.pop().unwrap());
        }
        if operands.is_empty() {
            return Some(Operand::Unknown);
        }
        // String concatenation is semantically significant for taint
        // (`"...' + id + "'"` builds a query); record the operator so
        // later constraint/value tracking can classify the shape.
        let op_name = match operator.as_deref() {
            Some("+") | None => "concat".to_string(),
            Some(o) => o.to_string(),
        };
        // Fold operands left-associative: ((a op b) op c).
        let mut it = operands.into_iter();
        let mut acc = it.next().unwrap();
        for rhs in it {
            let next_dest = self.new_temp(node);
            self.ir.push_instruction(
                self.current_block,
                Instruction::BinaryOp {
                    dest: next_dest,
                    op: op_name.clone(),
                    lhs: acc,
                    rhs: rhs.clone(),
                },
            );
            acc = Operand::Var(next_dest);
        }
        Some(acc)
    }
    /// Lower `a && b` / `a || b` with a side-effecting right operand as a
    /// branch, the way the source evaluates it.
    ///
    /// The left operand decides: `a && b` evaluates `b` only when `a` is
    /// truthy, `a || b` only when `a` is falsy. Each side binds the result
    /// variable (the left operand where the short circuit fires), and the
    /// SSA pass turns the two bindings into a phi. No arm scope is pushed:
    /// an assignment in the right operand mutates the enclosing binding,
    /// which is what C and JavaScript give it.
    pub(super) fn visit_short_circuit(
        &mut self,
        node: Node,
        op: &str,
        lhs_node: Node,
        rhs_node: Node,
    ) -> Option<Operand> {
        let lhs = self.visit_node(lhs_node).unwrap_or(Operand::Unknown);
        let const_before = self.const_snapshot();
        let dest = self.new_temp(node);

        let rhs_block = self.ir.new_block();
        let short_block = self.ir.new_block();
        let merge_block = self.ir.new_block();
        let short_circuits_on_true = op == "&&";
        self.ir.set_terminator(
            self.current_block,
            Terminator::Branch {
                cond: lhs.clone(),
                true_block: if short_circuits_on_true {
                    rhs_block
                } else {
                    short_block
                },
                false_block: if short_circuits_on_true {
                    short_block
                } else {
                    rhs_block
                },
            },
        );
        self.ir.add_edge(self.current_block, rhs_block);
        self.ir.add_edge(self.current_block, short_block);

        // The operand that fired the short circuit is the result.
        self.current_block = short_block;
        self.ir.push_instruction(
            self.current_block,
            Instruction::Assign {
                dest,
                src: lhs.clone(),
            },
        );
        self.ir
            .set_terminator(self.current_block, Terminator::Jump(merge_block));
        self.ir.add_edge(self.current_block, merge_block);

        // The operand the operator actually reaches.
        self.current_block = rhs_block;
        let rhs = self.visit_node(rhs_node).unwrap_or(Operand::Unknown);
        self.ir
            .push_instruction(self.current_block, Instruction::Assign { dest, src: rhs });
        self.ir
            .set_terminator(self.current_block, Terminator::Jump(merge_block));
        self.ir.add_edge(self.current_block, merge_block);

        self.forget_const(dest);
        self.const_join(&const_before);
        self.current_block = merge_block;
        Some(Operand::Var(dest))
    }
    /// Read-modify-write for `arg++` / `++arg` style updates.
    /// Returns the operand the expression evaluates to (old value for
    /// postfix, new value for prefix), or `None` when the argument has no
    /// supported lvalue form (no write-back possible).
    pub(super) fn lower_update(
        &mut self,
        node: Node,
        arg_node: Node,
        bin_op: &str,
        is_postfix: bool,
    ) -> Option<Operand> {
        let lval = self.visit_lvalue(arg_node)?;
        Some(match lval {
            LValue::Variable(dest) => {
                let cur = Operand::Var(dest);
                let result = if is_postfix {
                    // Freeze the old value before the increment redefines dest.
                    let old = self.new_temp(node);
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::Assign {
                            dest: old,
                            src: cur.clone(),
                        },
                    );
                    Operand::Var(old)
                } else {
                    cur.clone()
                };
                let step = self.new_temp(node);
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::BinaryOp {
                        dest: step,
                        op: bin_op.to_string(),
                        lhs: cur,
                        rhs: Operand::IntLiteral(1),
                    },
                );
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::Assign {
                        dest,
                        src: Operand::Var(step),
                    },
                );
                result
            }
            LValue::Field { base, field } => {
                let mem_in = self.memory_var;
                let load_field = field.clone();
                let (cur, step) = self.read_modify(node, bin_op, Operand::IntLiteral(1), |dest| {
                    Instruction::LoadField {
                        dest,
                        mem_in,
                        base,
                        field: load_field,
                    }
                });
                self.store_field(
                    base,
                    field,
                    Operand::Var(step),
                    Some((node.start_byte(), node.end_byte())),
                );
                if is_postfix {
                    Operand::Var(cur)
                } else {
                    Operand::Var(step)
                }
            }
            LValue::Element { base, index } => {
                let mem_in = self.memory_var;
                let load_index = index.clone();
                let (cur, step) = self.read_modify(node, bin_op, Operand::IntLiteral(1), |dest| {
                    Instruction::LoadElement {
                        dest,
                        mem_in,
                        base,
                        index: load_index,
                    }
                });
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::StoreElement {
                        mem_out: self.memory_var,
                        mem_in: self.memory_var,
                        base,
                        index,
                        src: Operand::Var(step),
                    },
                );
                if is_postfix {
                    Operand::Var(cur)
                } else {
                    Operand::Var(step)
                }
            }
        })
    }
}
