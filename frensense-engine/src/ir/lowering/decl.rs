// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use crate::ir::function::*;
use crate::ir::lowering::LoweringContext;
use crate::ir::lowering::lvalue::LValue;
use frensense_lang::NodeRole;
use tree_sitter::Node;

impl<'a> LoweringContext<'a> {
    /// Lowers a declaration node.
    ///
    /// Handles `name = value`, multi-target forms (`body, err := f(x)`), destructuring (`const { a, b } = obj` becomes one `LoadField` per property), declaration-position member or element stores (`m["k"] = v`) and value-less declarations (`char *p;`). A container statement lowers each of its declarators. Declared names are flagged `declared`, except under `static` or `extern` storage.
    ///
    /// Returns `None`: a declaration produces no value.
    pub(crate) fn visit_declaration(
        &mut self,
        node: Node,
        name_field: &str,
        value_field: &str,
    ) -> Option<Operand> {
        // `static char *p;` / `extern char **environ;` inside a body names
        // static storage, not a stack slot.
        let mut cursor = node.walk();
        let nonlocal = node.children(&mut cursor).any(|c| {
            self.spec.is_storage_class_specifier(c.kind())
                && matches!(
                    &self.source[c.start_byte()..c.end_byte()],
                    "static" | "extern"
                )
        });
        let prev = self.nonlocal_decl;
        if nonlocal {
            self.nonlocal_decl = true;
        }
        let out = self.visit_declaration_inner(node, name_field, value_field);
        self.nonlocal_decl = prev;
        out
    }

    fn visit_declaration_inner(
        &mut self,
        node: Node,
        name_field: &str,
        value_field: &str,
    ) -> Option<Operand> {
        // `const name = value;`, bind the name in the current scope.
        // If the node itself carries a name (variable_declarator),
        // lower the value and record the binding. Container statements
        // (lexical_declaration) have no name/value fields and fall
        // through to the child walk, which re-enters here per
        // declarator.
        let value_node = node.child_by_field_name(value_field);
        let name_node = node
            .child_by_field_name(name_field)
            .map(|n| self.spec.unwrap_declarator_node(n));

        match (name_node, value_node) {
            (Some(name_node), Some(value_node))
                if matches!(self.classify_node(name_node.kind()), NodeRole::Identifier) =>
            {
                // Simple `const name = value`.
                let rhs_op = self.visit_node(value_node).unwrap_or(Operand::Unknown);
                if let Operand::Var(dest) = self.resolve_identifier(name_node) {
                    self.mark_declared(dest);
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::Assign {
                            dest,
                            src: rhs_op.clone(),
                        },
                    );
                    self.record_const(dest, value_node, &rhs_op);
                }
                None
            }
            _ if let Some(list) = node.child_by_field_name(name_field)
                && self.is_multi_target(list)
                && value_node.is_some() =>
            {
                let value_node = value_node.expect("checked above");
                // A literal tuple on the right (`a, b = q, "x"`, Python's
                // plain assignment form) binds element by element. Binding
                // the whole right side to every target gave both names the
                // last element, so `a` never carried `q`.
                if let Some(values) = self.tuple_elements(list, value_node) {
                    let mut cursor = list.walk();
                    let targets: Vec<Node> = list.named_children(&mut cursor).collect();
                    for (target, value) in targets.into_iter().zip(values) {
                        let op = self.visit_node(value).unwrap_or(Operand::Unknown);
                        self.bind_target(target, op);
                    }
                    return None;
                }
                // `body, err := f(x)`: bind the tuple result to each target.
                let rhs_op = self.visit_node(value_node).unwrap_or(Operand::Unknown);
                self.bind_each_target(list, &rhs_op);
                None
            }
            (Some(pattern), Some(value_node)) if self.is_destructuring_pattern(pattern.kind()) => {
                // Destructuring: `const { a: x, b } = obj`.
                // Lower the RHS first (it defines the base value).
                if let Some(Operand::Var(base)) = self.visit_node(value_node) {
                    self.bind_pattern(pattern, base);
                }
                None
            }
            (Some(lhs), Some(value_node)) if self.is_declaration_assignment(lhs.kind()) => {
                // Python-style member/element store: `m['k'] = v`,
                // `obj.attr = v`. Without this arm the Declaration
                // fall-through re-visits the LHS as an r-value read
                // and the store (and its taint) is lost entirely.
                let rhs_op = self.visit_node(value_node).unwrap_or(Operand::Unknown);
                if let Some(lval) = self.visit_lvalue(lhs) {
                    match lval {
                        LValue::Variable(dest) => {
                            self.mark_declared(dest);
                            self.ir.push_instruction(
                                self.current_block,
                                Instruction::Assign {
                                    dest,
                                    src: rhs_op.clone(),
                                },
                            );
                            self.record_const(dest, value_node, &rhs_op);
                        }
                        LValue::Field { base, field } => self.store_field(
                            base,
                            field,
                            rhs_op,
                            Some((node.start_byte(), node.end_byte())),
                        ),
                        LValue::Element { base, index } => {
                            self.ir.push_instruction(
                                self.current_block,
                                Instruction::StoreElement {
                                    mem_out: self.memory_var,
                                    mem_in: self.memory_var,
                                    base,
                                    index,
                                    src: rhs_op,
                                },
                            );
                        }
                    }
                }
                None
            }
            (Some(name_node), None)
                if matches!(self.classify_node(name_node.kind()), NodeRole::Identifier) =>
            {
                // Value-less declaration: `char *p;`, `let h;`, `x: int`.
                // The name is never assigned in this statement, but the
                // binding is still provably function-scoped.
                if let Operand::Var(dest) = self.resolve_identifier(name_node) {
                    self.mark_declared(dest);
                }
                // Sibling declarators of the same statement
                // (`int *a, *b;`): identifiers get bound and marked here;
                // initializer-bearing declarators recurse through the
                // regular arms, which mark their own names.
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    let inner = self.spec.unwrap_declarator_node(child);
                    if matches!(self.classify_node(inner.kind()), NodeRole::Identifier)
                        && !matches!(
                            self.classify_node(child.kind()),
                            NodeRole::Declaration { .. }
                        )
                    {
                        if let Operand::Var(dest) = self.resolve_identifier(inner) {
                            self.mark_declared(dest);
                        }
                    } else {
                        self.visit_node(child);
                    }
                }
                None
            }
            _ => {
                // Container: lower children (each declarator hits the
                // (name, value) arm above).
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.is_named() {
                        self.visit_node(child);
                    }
                }
                None
            }
        }
    }

    /// Binds the names inside a destructuring pattern to the parts of `base`.
    ///
    /// `const { a: x, b } = obj` and a destructured parameter
    /// (`function run({ h }: Opts)`) bind the same way: one load per name,
    /// `LoadField` for an object member and `LoadElement` for an array
    /// position. A nested pattern (`{ a: { b } }`) recurses through the load
    /// it just emitted, so the inner name reads that part instead of the whole
    /// value - which is why `const { a: { b } } = obj; eval(b)` used to leave
    /// `b` undefined. A rest element (`{ a, ...rest }`, `[head, ...tail]`)
    /// takes whatever is left, so it binds the whole `base`.
    pub(crate) fn bind_pattern(&mut self, pattern: Node, base: VarId) {
        if !self.is_destructuring_pattern(pattern.kind()) {
            // A plain identifier target binds the whole value.
            if let Operand::Var(dest) = self.resolve_identifier(pattern) {
                self.mark_declared(dest);
                self.ir.push_instruction(
                    self.current_block,
                    Instruction::Assign {
                        dest,
                        src: Operand::Var(base),
                    },
                );
                self.forget_const(dest);
            }
            return;
        }
        let array = self.spec.is_array_pattern(pattern.kind());
        let mut cursor = pattern.walk();
        let parts: Vec<Node> = pattern.named_children(&mut cursor).collect();
        for part in parts {
            let (key, target) = match part.kind() {
                // `key: target`.
                kind if self.is_pair_pattern(kind) => (
                    part.child_by_field_name("key"),
                    part.child_by_field_name("value"),
                ),
                // `{ a = fallback }` binds `a` from the member `a`.
                kind if self.spec.is_assignment_pattern(kind) => (
                    part.child_by_field_name("left"),
                    part.child_by_field_name("left"),
                ),
                // `...rest` is not a name: it takes the remaining value.
                kind if self.spec.is_rest_pattern(kind) => (None, part.named_child(0)),
                // Shorthand `{ a }` / positional `[a]`: the name is the key.
                _ => (Some(part), Some(part)),
            };
            let Some(target) = target else { continue };
            let part_name = key.map(|k| self.source[k.start_byte()..k.end_byte()].to_string());
            let nested = self.is_destructuring_pattern(target.kind());
            let dest = if nested {
                // A nested pattern is the flat form written twice:
                // `{ body: { name } }` means `const { body } = x; const {
                // name } = body`. The intermediate carries the part's name so
                // name vocabulary (a variable named `body` is a request body)
                // sees the variable the flat form would have created.
                self.new_named_temp(target, part_name.clone())
            } else {
                let Operand::Var(dest) = self.resolve_identifier(target) else {
                    continue;
                };
                dest
            };
            self.mark_declared(dest);
            let load = match part_name {
                None => Instruction::Assign {
                    dest,
                    src: Operand::Var(base),
                },
                // An array position is not a key: any element may be read.
                Some(_) if array => Instruction::LoadElement {
                    dest,
                    mem_in: self.memory_var,
                    base,
                    index: Operand::Unknown,
                },
                Some(field) => Instruction::LoadField {
                    dest,
                    mem_in: self.memory_var,
                    base,
                    field,
                },
            };
            self.ir.push_instruction(self.current_block, load);
            // A destructured element is not the whole RHS.
            self.forget_const(dest);
            if nested {
                self.bind_pattern(target, dest);
            }
        }
    }

    /// Flags a var as bound by a declaration lowered inside this function's
    /// body. Uninitialized-free analysis only reports `declared` vars:
    /// vars created at first expression use are file/module/header globals
    /// (initialized elsewhere), never never-assigned locals.
    pub(crate) fn mark_declared(&mut self, var: VarId) {
        if self.nonlocal_decl {
            return;
        }
        if let Some(meta) = self.ir.var_metadata.get_mut(&var) {
            meta.declared = true;
        }
    }
}
