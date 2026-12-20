// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use crate::ir::function::*;
use crate::ir::lowering::LoweringContext;
use crate::ir::lowering::lvalue::LValue;
use crate::ir::lowering::positional_fn_name;
use frensense_lang::NodeRole;
use tree_sitter::Node;

impl<'a> LoweringContext<'a> {
    /// Lowers a call expression, `callee(args)`, into one call instruction whose result is a fresh variable.
    ///
    /// A callee that is a plain identifier becomes a `CallStatic`; a callee that is a member access (`obj.method`) becomes a `CallVirtual` with the object as receiver; anything else (a call result, a parenthesised expression) becomes a `CallPointer`. A keyword argument keeps its written position in `args` and records its name in `arg_names`. For C and C++, a call to a function that never returns (such as `exit`) also ends the block with a `Throw` terminator.
    ///
    /// Returns the variable holding the call's result.
    ///
    /// # Panics
    ///
    /// Does not panic in practice: the one `unwrap` on a keyword argument's value is guarded by an `is_some` check on the same node.
    pub(crate) fn visit_call(
        &mut self,
        node: Node,
        callee_field: &str,
        args_field: &str,
    ) -> Option<Operand> {
        let callee_node = node.child_by_field_name(callee_field)?;
        // Some grammars don't give the args child a field name
        // (tree-sitter-rust `macro_invocation` has `macro` but
        // `token_tree` is fieldless), fall back to the last named
        // child, which is the argument container in every grammar we
        // ship.
        let args_node = match node.child_by_field_name(args_field) {
            Some(a) => Some(a),
            None => {
                let mut fc = node.walk();
                let kids: Vec<_> = node.children(&mut fc).filter(|c| c.is_named()).collect();
                kids.last().copied()
            }
        }?;

        // `args` stays positionally ordered (existing slot-based facts keep
        // working); `arg_names[i]` carries the keyword name when the source
        // spelled one, empty otherwise. A name is metadata, not a slot: the
        // value still lands at its written position so an absent optional
        // argument cannot shift it.
        let mut args = Vec::new();
        let mut arg_names: Vec<String> = Vec::new();
        let mut cursor = args_node.walk();
        for child in args_node.children(&mut cursor) {
            if !child.is_named() {
                continue;
            }
            // Python spreads the keyword name right into the argument
            // node: `set_cookie("sid", "abc", secure=False)` is an
            // `assignment_expression` whose left is the flag name and
            // whose right is its value (`secure`, `False`). There is no
            // separate `keyword_argument` node in the py3.10 grammar, so
            // walk such a child directly into the argument list and keep
            // the slot at the written position (a name is metadata, not
            // a slot): an earlier omitted optional cannot shift it.
            if matches!(
                self.classify_node(child.kind()),
                NodeRole::Assignment { .. }
            ) && let Some(name_node) = child.child_by_field_name("left")
                && child.child_by_field_name("right").is_some()
            {
                if let Some(op) = self.visit_node(child.child_by_field_name("right").unwrap()) {
                    args.push(op);
                    arg_names.push(
                        self.source[name_node.start_byte()..name_node.end_byte()].to_string(),
                    );
                }
                continue;
            }
            if let NodeRole::KeywordArgument {
                name_field,
                value_field,
            } = self.classify_node(child.kind())
            {
                let name = child
                    .child_by_field_name(&*name_field)
                    .map(|n| self.source[n.start_byte()..n.end_byte()].to_string())
                    .unwrap_or_default();
                let value = child.child_by_field_name(&*value_field).unwrap_or(child);
                if let Some(op) = self.visit_node(value) {
                    args.push(op);
                    arg_names.push(name);
                }
                continue;
            }
            // A function value owns its body: extraction lowers it into a
            // dedicated IR, so `visit_node` yields nothing and the argument
            // slot used to disappear. `xs.map((x) => SQL + x)` then lowered
            // to `CallVirtual { method: "map", args: [] }`, the call graph
            // had no callback to resolve, and the callback's result never
            // reached the call's destination (issue #197, JavaScript form).
            // The extracted IR's name is the reference, exactly like a
            // function passed by name.
            if self.spec.is_function_value(child.kind()) {
                args.push(Operand::StringLiteral(positional_fn_name(
                    child.start_byte(),
                )));
                arg_names.push(String::new());
                continue;
            }
            if let Some(op) = self.visit_node(child) {
                args.push(op);
                arg_names.push(String::new());
            }
        }

        let dest = self.new_temp(node);

        let callee_role = self.classify_node(callee_node.kind());
        // `((v) => { … })(x)` and `(function (v) { … })(x)`: the callee IS the
        // function body, extracted under its own name. `visit_node` on an
        // inline function value yields nothing, so the call used to lower to
        // `CallPointer { func_ptr: Unknown }`, the call graph had no target,
        // and the body's sink never saw the argument.
        if let Some(fn_node) = inline_function_callee(callee_node, self.spec) {
            let func = self
                .spec
                .function_name_node(fn_node)
                .map(|n| self.source[n.start_byte()..n.end_byte()].to_string())
                .unwrap_or_else(|| positional_fn_name(fn_node.start_byte()));
            self.ir.push_instruction(
                self.current_block,
                Instruction::CallStatic {
                    dest: Some(dest),
                    mem_out: self.memory_var,
                    mem_in: self.memory_var,
                    func,
                    args,
                    arg_names,
                },
            );
        } else if matches!(callee_role, NodeRole::Identifier) {
            let func_name =
                self.source[callee_node.start_byte()..callee_node.end_byte()].to_string();
            self.ir.push_instruction(
                self.current_block,
                Instruction::CallStatic {
                    dest: Some(dest),
                    mem_out: self.memory_var, // Generates new memory state
                    mem_in: self.memory_var,
                    func: func_name.clone(),
                    args,
                    arg_names,
                },
            );
            // `exit(1)` / `abort()` end the path: control never reaches the
            // join after the `if`. Without this the failure branch of
            // `if (!p) { exit(1); }` flowed back into the loop or the code
            // below, so an allocation looked live on a path that cannot exist.
            // `Throw` is the existing "path ends abnormally, no successors".
            if matches!(self.spec.name(), "c" | "cpp")
                && crate::checks::noreturn::is_noreturn(&func_name)
            {
                self.ir.set_terminator(
                    self.current_block,
                    Terminator::Throw {
                        src: Operand::Unknown,
                    },
                );
            }
        } else if let Some(LValue::Field { base, field }) = self.visit_lvalue(callee_node) {
            self.ir.push_instruction(
                self.current_block,
                Instruction::CallVirtual {
                    dest: Some(dest),
                    mem_out: self.memory_var,
                    mem_in: self.memory_var,
                    method: field,
                    receiver: Operand::Var(base),
                    args,
                    arg_names,
                },
            );
        } else if let Some((obj, prop)) = match callee_role {
            NodeRole::MemberAccess {
                object_field,
                property_field,
            } => callee_node
                .child_by_field_name(&*object_field)
                .zip(callee_node.child_by_field_name(&*property_field)),
            _ => None,
        } {
            let method = self.source[prop.start_byte()..prop.end_byte()].to_string();
            let obj_op = self.visit_node(obj).unwrap_or(Operand::Unknown);
            let recv_var = match obj_op {
                Operand::Var(v) => v,
                other => {
                    let temp = self.new_temp(obj);
                    self.ir.push_instruction(
                        self.current_block,
                        Instruction::Assign {
                            dest: temp,
                            src: other,
                        },
                    );
                    temp
                }
            };
            self.ir.push_instruction(
                self.current_block,
                Instruction::CallVirtual {
                    dest: Some(dest),
                    mem_out: self.memory_var,
                    mem_in: self.memory_var,
                    method,
                    receiver: Operand::Var(recv_var),
                    args,
                    arg_names,
                },
            );
        } else {
            // Unresolvable callee shape: an indirect call through whatever
            // the callee expression evaluates to.
            let func_op = self.visit_node(callee_node).unwrap_or(Operand::Unknown);
            self.ir.push_instruction(
                self.current_block,
                Instruction::CallPointer {
                    dest: Some(dest),
                    mem_out: self.memory_var,
                    mem_in: self.memory_var,
                    func_ptr: func_op,
                    args,
                    arg_names,
                },
            );
        }

        Some(Operand::Var(dest))
    }
}

/// The function value a call target spells directly, with its enclosing
/// parentheses removed.
fn inline_function_callee<'t>(
    callee: Node<'t>,
    spec: &dyn frensense_lang::spec::LanguageSpec,
) -> Option<Node<'t>> {
    let mut cur = callee;
    for _ in 0..8 {
        if spec.is_function_value(cur.kind()) {
            return Some(cur);
        }
        if !cur.kind().contains("parenthesized") {
            return None;
        }
        cur = cur.named_child(0)?;
    }
    None
}
