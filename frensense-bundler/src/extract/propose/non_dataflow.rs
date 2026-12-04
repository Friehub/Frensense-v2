// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use frensense_engine::analysis::taint::facts::{GuardBypassFact, SchemaPolicyFact};
use frensense_engine::ir::function::{FunctionIR, Instruction, Operand};

use super::super::noise::looks_taint_relevant;
use super::Candidate;

pub(super) fn propose(pos_irs: &[FunctionIR], neg_irs: &[FunctionIR]) -> Vec<Candidate> {
    let mut candidates = url_guard_bypass(pos_irs);
    candidates.extend(credential_guard_bypass(pos_irs));
    candidates.extend(schema_policies(pos_irs, neg_irs));
    candidates
}

/// A URL-shaped parameter checked with a containment call is a guard-bypass
/// candidate: the code tries to clamp a redirect or URL input, and the clamp is
/// the thing worth teaching.
fn url_guard_bypass(pos_irs: &[FunctionIR]) -> Vec<Candidate> {
    let mut candidates = Vec::new();

    for ir in pos_irs {
        let param_names: Vec<String> = ir
            .parameters
            .iter()
            .filter_map(|p| ir.var_metadata.get(p).and_then(|m| m.source_name.clone()))
            .collect();
        let has_url = param_names.iter().any(|n| {
            let lower = n.to_ascii_lowercase();
            lower.contains("url") || lower.contains("redirect")
        });
        if !has_url {
            continue;
        }
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let callee = match instr {
                    Instruction::CallVirtual { method, .. } => method,
                    Instruction::CallStatic { func, .. } => func,
                    _ => continue,
                };
                let segment = callee.rsplit('.').next().unwrap_or(callee);
                if !["includes", "indexOf", "contains"].contains(&segment)
                    && looks_taint_relevant(segment)
                {
                    candidates.push(Candidate::GuardBypass {
                        fact: GuardBypassFact {
                            containment_callees: vec![segment.to_string()],
                            ..Default::default()
                        },
                    });
                }
            }
        }
    }

    candidates
}

/// A password-ish value reaching a sink that is not a hasher, or a secret-ish
/// value reaching one that is, is a credential guard-bypass candidate.
fn credential_guard_bypass(pos_irs: &[FunctionIR]) -> Vec<Candidate> {
    let mut candidates = Vec::new();

    for ir in pos_irs {
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let (callee, args) = match instr {
                    Instruction::CallVirtual { method, args, .. } => (method, args),
                    Instruction::CallStatic { func, args, .. } => (func, args),
                    _ => continue,
                };
                let segment = callee.rsplit('.').next().unwrap_or(callee);
                for arg in args {
                    let Operand::Var(var) = arg else {
                        continue;
                    };
                    let Some(source_name) = ir
                        .var_metadata
                        .get(var)
                        .and_then(|meta| meta.source_name.clone())
                    else {
                        continue;
                    };
                    let lower = source_name.to_ascii_lowercase();
                    let is_password = [
                        "password",
                        "passwd",
                        "pwd",
                        "cleartextpassword",
                        "clearpassword",
                        "newpassword",
                    ]
                    .contains(&lower.as_str());
                    if is_password
                        && ![
                            "hash",
                            "hashPassword",
                            "hashpw",
                            "setPassword",
                            "set_password",
                            "setSecret",
                            "set_secret",
                        ]
                        .contains(&segment)
                    {
                        candidates.push(Candidate::GuardBypass {
                            fact: GuardBypassFact {
                                credential_sinks: vec![segment.to_string()],
                                ..Default::default()
                            },
                        });
                    }
                    if !is_password
                        && [
                            "hash",
                            "hashPassword",
                            "hashpw",
                            "setPassword",
                            "set_password",
                            "setSecret",
                            "set_secret",
                        ]
                        .contains(&segment)
                        && (lower.contains("secret")
                            || lower.contains("key")
                            || lower.contains("token")
                            || lower.contains("auth"))
                    {
                        candidates.push(Candidate::GuardBypass {
                            fact: GuardBypassFact {
                                credential_params: vec![source_name],
                                ..Default::default()
                            },
                        });
                    }
                }
            }
        }
    }

    candidates
}

/// Schema policies: a numeric `describe`/`description` hint teaches the
/// builders and bound keywords, and a negative-only bound method teaches the
/// enforcer.
fn schema_policies(pos_irs: &[FunctionIR], neg_irs: &[FunctionIR]) -> Vec<Candidate> {
    let mut candidates = Vec::new();

    for ir in pos_irs {
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let Instruction::CallVirtual { method, args, .. } = instr else {
                    continue;
                };
                let segment = method.rsplit('.').next().unwrap_or(method);
                if segment != "describe" && segment != "description" {
                    continue;
                }
                let Some(Operand::StringLiteral(text)) = args.first() else {
                    continue;
                };
                let lower = text.to_ascii_lowercase();
                if !lower.chars().any(|c| c.is_ascii_digit()) {
                    continue;
                }
                for other_block in ir.blocks.values() {
                    for other_instr in &other_block.instructions {
                        let Instruction::CallVirtual { method, .. } = other_instr else {
                            continue;
                        };
                        let other_segment = method.rsplit('.').next().unwrap_or(method);
                        if !is_schema_bound_method(other_segment) {
                            candidates.push(Candidate::SchemaPolicy {
                                fact: SchemaPolicyFact {
                                    builders: vec![other_segment.to_string()],
                                    ..Default::default()
                                },
                            });
                        }
                    }
                }
                for word in lower.split_whitespace() {
                    let clean: String = word.chars().filter(|c| c.is_alphabetic()).collect();
                    if clean.len() >= 3
                        && !["maximum", "max", "minimum", "min", "limit", "up to"]
                            .contains(&clean.as_str())
                    {
                        candidates.push(Candidate::SchemaPolicy {
                            fact: SchemaPolicyFact {
                                bound_keywords: vec![clean],
                                ..Default::default()
                            },
                        });
                    }
                }
            }
        }
    }

    for ir in neg_irs {
        for block in ir.blocks.values() {
            for instr in &block.instructions {
                let Instruction::CallVirtual { method, .. } = instr else {
                    continue;
                };
                let segment = method.rsplit('.').next().unwrap_or(method);
                if !is_schema_bound_method(segment) {
                    candidates.push(Candidate::SchemaPolicy {
                        fact: SchemaPolicyFact {
                            enforcers: vec![segment.to_string()],
                            ..Default::default()
                        },
                    });
                }
            }
        }
    }

    candidates
}

fn is_schema_bound_method(segment: &str) -> bool {
    [
        "number",
        "int",
        "float",
        "bigint",
        "max",
        "min",
        "minimum",
        "maximum",
        "multipleOf",
        "step",
        "describe",
        "description",
    ]
    .contains(&segment)
}
