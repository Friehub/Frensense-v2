// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The weak-hash / weak-crypto rule: non-dataflow policy assertions over lowered IR.
//!
//! Taint analysis answers "does attacker-controlled data reach a dangerous
//! API?", but a whole class of vulnerabilities has no taint path at all:
//! weak cryptographic primitives (MD5 for passwords), hardcoded credentials,
//! insecure JWT algorithms (`{ algorithm: 'none' }`), disabled TLS
//! verification. The bug is in *which API / which constant* the developer
//! chose, not in how data flows.
//!
//! Each rule is a function over one [`FunctionIR`] plus the language spec's
//! knowledge tables. A rule fires a [`CheckerFinding`] when its pattern
//! matches; no sources, sinks or sanitizers are consulted. This keeps the
//! checker immune to taint-config drift and free to run per function in
//! parallel.

use crate::analysis::taint::facts::FactTable;
#[cfg(test)]
mod tests;

use crate::checks::CheckerFinding;
use crate::checks::Provenance;
use crate::checks::last_segment;
use crate::ir::function::{FunctionIR, Instruction, Operand, strip_quotes};

// Weak-hash, key-size and insecure-selector policy tables are FACT DATA:
// the engine reads only `FactTable` fields, seeded by the language spec
// (the default pack) and extended by `.frc` bundles. No bootstrap
// vocabulary is referenced from this module.

/// Security-context qualification for the hash-wrapper rule: the
/// enclosing function's name when it hints at security code
/// (`facts.security_context_hints`), else `None`. A cheap static stand-in
/// for the full receiver-chain walk, which needs cross-function
/// information; the corpus replay gate learns wrapper-to-primitive
/// mappings from pairs instead.
fn receiver_path(ir: &FunctionIR, facts: &FactTable) -> Option<String> {
    let n = ir.name.to_ascii_lowercase();
    if facts.security_context_hints.iter().any(|h| n.contains(h)) {
        return Some(ir.name.clone());
    }
    None
}

/// The weak-hash / weak-crypto rule: scan one function for security-weak
/// primitives.
pub(crate) fn check(ir: &FunctionIR, facts: &FactTable) -> Vec<CheckerFinding> {
    check_function(ir, facts)
}

/// Scans one function for weak primitives: built-in and learned weak-crypto rules (including selector literals resolved through constant assignments) and suspicious hash wrappers. [`check`] is the entry point the check registry calls.
pub(crate) fn check_function(ir: &FunctionIR, facts: &FactTable) -> Vec<CheckerFinding> {
    // The value lattice lets selector rules see through constant
    // assignments: `const alg = 'none'; jwt.sign(payload, secret, alg)`
    // must fire even though the selector operand is a var, not a literal.
    let values = crate::analysis::value::analyze(ir);
    let mut findings = Vec::new();
    for block in ir.blocks.values() {
        for instr in &block.instructions {
            match instr {
                Instruction::CallStatic { func, args, .. } => {
                    check_call(
                        ir,
                        func,
                        func,
                        args,
                        ir.instr_span(instr),
                        &values,
                        facts,
                        &mut findings,
                    );
                }
                Instruction::CallVirtual {
                    method,
                    receiver,
                    args,
                    ..
                } => {
                    let path = crate::analysis::forward::receiver_call_path(ir, receiver, method);
                    check_call(
                        ir,
                        method,
                        &path,
                        args,
                        ir.instr_span(instr),
                        &values,
                        facts,
                        &mut findings,
                    );
                }
                _ => {}
            }
        }
    }
    findings
}

/// Resolve an argument operand to its string-literal value: direct literal,
/// or a var whose lattice value is a provable string constant.
/// The argument's literal token (a bool rendered as `true`/`false`, or a
/// stripped string literal), lowercased: the form a pack-declared disclaimer
/// takes.
fn disclaimer_token(arg: &Operand, values: &crate::analysis::value::ValueInfo) -> Option<String> {
    match arg {
        Operand::BoolLiteral(b) => Some(if *b { "true" } else { "false" }.to_string()),
        Operand::Var(v) => match values.const_bool(*v) {
            Some(b) => Some(if b { "true" } else { "false" }.to_string()),
            None => arg_str_literal(arg, values).map(str::to_ascii_lowercase),
        },
        other => arg_str_literal(other, values).map(str::to_ascii_lowercase),
    }
}

fn arg_str_literal<'a>(
    arg: &'a Operand,
    values: &'a crate::analysis::value::ValueInfo,
) -> Option<&'a str> {
    match arg {
        Operand::StringLiteral(s) => Some(strip_quotes(s)),
        // Lattice constants carry the lowering's raw quote characters, same
        // as direct string literals: strip before matching.
        Operand::Var(v) => values.const_str(*v).map(strip_quotes),
        _ => None,
    }
}

/// Resolve an argument operand to its integer-literal value: direct literal,
/// or a var whose lattice value is a provable integer constant.
fn arg_int_literal(arg: &Operand, values: &crate::analysis::value::ValueInfo) -> Option<i64> {
    match arg {
        Operand::IntLiteral(n) => Some(*n),
        Operand::Var(v) => values.const_int(*v),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)] // fact/lattice/out plumbing, no meaningful grouping
fn check_call(
    ir: &FunctionIR,
    callee: &str,
    full_path: &str,
    args: &[Operand],
    span: Option<(usize, usize)>,
    values: &crate::analysis::value::ValueInfo,
    facts: &FactTable,
    out: &mut Vec<CheckerFinding>,
) {
    // Receiver chains are matched by last segment: `security.hash` and bare
    // `hash` both hit the `hash` rule. This is deliberately over-approximate
    // (a user object with an unrelated `.hash` method also fires); the
    // message names the call, and false positives of this class are rare
    // relative to the cost of tracking receiver types through the IR.
    let callee_seg = last_segment(callee);
    let callee_lower = callee_seg.to_ascii_lowercase();
    let path_lower = full_path.to_ascii_lowercase();
    // A rule name that carries a receiver (`Math.random`, `random.random`)
    // is matched against the whole call path; one that does not (`md5`,
    // `createHash`) keeps the last-segment match. Without this, a pack entry
    // for `Math.random` would also fire on every unrelated `.random()`.
    let names_call = |rule_call: &str| {
        let rule_call = rule_call.to_ascii_lowercase();
        if rule_call.contains('.') {
            path_lower == rule_call || path_lower.ends_with(&format!(".{rule_call}"))
        } else {
            last_segment(&rule_call).to_ascii_lowercase() == callee_lower
        }
    };

    if callee_lower == "ajv" {
        for arg in args {
            if let Operand::Var(v) = arg {
                let has_data_true = ir.blocks.values().any(|b| {
                    b.instructions.iter().any(|i| {
                        if let Instruction::StoreField {
                            base, field, src, ..
                        } = i
                        {
                            if *base == *v && field == "$data" {
                                match src {
                                    Operand::BoolLiteral(true) => true,
                                    Operand::StringLiteral(s) => strip_quotes(s) == "true",
                                    Operand::Var(sv) => {
                                        values.const_bool(*sv) == Some(true)
                                            || values.const_str(*sv).map(strip_quotes)
                                                == Some("true")
                                    }
                                    _ => false,
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    })
                }) || ir
                    .var_metadata
                    .get(v)
                    .is_some_and(|m| m.object_keys.contains(&"$data".to_string()));
                if has_data_true {
                    out.push(CheckerFinding {
                        provenance: Provenance::Spec,
                        function: ir.name.clone(),
                        rule: "regex".to_string(),
                        message: "Insecure Ajv configuration with `$data: true` enables catastrophic ReDoS via payload-supplied regex".to_string(),
                        params: vec![("callee", callee_seg.to_string())],
                        span,
                        severity: "High".to_string(),
                    });
                    return;
                }
            }
        }
    }

    // A weak-primitive call that carries an explicit disclaimer argument is
    // the caller disclaiming security use (`has_md5(data, false)` marks the
    // digest as a checksum / cache key): not a credential or integrity
    // policy violation.
    //
    // Which tokens disclaim is pack knowledge
    // ([`FactTable::weak_hash_disclaimer_tokens`]); the engine supplies only
    // the mechanism - slot 0 is the data being hashed, so a disclaimer is
    // looked for among the trailing flag positions, and languages lower a
    // bare `false` either as a bool operand or as literal text.
    let disclaims_security = !facts.weak_hash_disclaimer_tokens.is_empty()
        && args.iter().skip(1).any(|a| {
            disclaimer_token(a, values)
                .is_some_and(|t| facts.weak_hash_disclaimer_tokens.contains(&t))
        });
    for rule in &facts.weak_hash_rules {
        if disclaims_security {
            break;
        }
        let provenance = Provenance::Spec;
        // Selector shape: `createHash('md5')`. Rules with
        // `requires_credential_context` fire only inside credential-named
        // functions or with credential-named parameters (a general-purpose
        // `createHash` doubles as a checksum API); rules without it fire
        // wherever a weak algorithm is named explicitly.
        if (!rule.requires_credential_context || in_credential_context(ir, facts))
            && rule.selector_calls.iter().any(|c| names_call(c))
            && let Some(sel) = args
                .get(rule.selector_slot)
                .and_then(|a| arg_str_literal(a, values))
                .map(str::to_ascii_lowercase)
            && rule.weak_selectors.contains(&sel)
        {
            out.push(CheckerFinding {
                provenance,
                function: ir.name.clone(),
                rule: rule.rule_id.to_string(),
                message: rule.message.clone(),
                params: vec![("callee", callee_seg.to_string()), ("sel", sel.to_string())],
                span,
                severity: rule.severity.to_string(),
            });
            return; // one finding per call site
        }
        // Bare shape: `md5(data)`. The credential-context gate applies here
        // too: a rule that is only a violation in a credential context (a
        // predictable PRNG feeding a token) must not fire where the same call
        // is benign.
        if (!rule.requires_credential_context || in_credential_context(ir, facts))
            && rule.bare_calls.iter().any(|c| names_call(c))
        {
            out.push(CheckerFinding {
                provenance,
                function: ir.name.clone(),
                rule: rule.rule_id.to_string(),
                message: rule.message.clone(),
                params: vec![("callee", callee_seg.to_string())],
                span,
                severity: rule.severity.to_string(),
            });
            return;
        }
    }

    // Evaluate corpus-learned weak crypto rules
    for fact in &facts.weak_crypto_rules {
        // A learned rule is language-scoped: the same call name in another
        // language (`app.run`, `fast_hash`) is not the API the corpus proved.
        // `None` is an unscoped (legacy/default-pack) rule.
        if fact
            .language
            .as_deref()
            .is_some_and(|lang| lang != ir.language.as_str())
        {
            continue;
        }
        let fact_call_seg = last_segment(&fact.call).to_ascii_lowercase();
        if fact_call_seg == callee_lower {
            if let Some(slot) = fact.selector_slot {
                if let Some(sel) = args
                    .get(slot)
                    .and_then(|a| arg_str_literal(a, values))
                    .map(str::to_ascii_lowercase)
                    && fact
                        .weak_selectors
                        .iter()
                        .any(|ws| ws.to_ascii_lowercase() == sel)
                {
                    out.push(CheckerFinding {
                        provenance: Provenance::Learned,
                        function: ir.name.clone(),
                        rule: fact.rule_id.clone(),
                        message: fact.message.clone(),
                        params: vec![("callee", callee_seg.to_string()), ("sel", sel.to_string())],
                        span,
                        severity: fact.severity.clone(),
                    });
                    return;
                }
            } else {
                out.push(CheckerFinding {
                    provenance: Provenance::Learned,
                    function: ir.name.clone(),
                    rule: fact.rule_id.clone(),
                    message: fact.message.clone(),
                    params: vec![("callee", callee_seg.to_string())],
                    span,
                    severity: fact.severity.clone(),
                });
                return;
            }
        }
    }

    // Hash-wrapper heuristic: a call named `hash`/`hashPassword` whose
    // receiver is a security-ish namespace. Matched by last segment of the
    // receiver chain when available; bare `hash(x)` is too generic to flag
    // on its own, so require a known crypto-receiver qualification.
    let spec_wrapper = facts
        .suspicious_hash_wrappers
        .contains(callee_lower.as_str());
    if spec_wrapper && let Some(path) = receiver_path(ir, facts) {
        out.push(CheckerFinding {
            provenance: Provenance::Spec,
            function: ir.name.clone(),
            rule: frensense_lang::rules::WEAK_HASH_WRAPPER.to_string(),
            message: String::new(),
            params: vec![("path", path.clone())],
            span,
            severity: String::new(),
        });
    }

    // Weak key size: a key-generation/parameter call whose bit-length
    // argument is a PROVABLE CONSTANT below the security floor. The value
    // lattice resolves `const bits = 512; generateKey(bits)` the same as a
    // direct literal, so wrapper indirection doesn't hide the weakness.
    for rule in &facts.key_size_rules {
        let provenance = Provenance::Spec;
        if last_segment(rule.call.as_str()).to_ascii_lowercase() != callee_lower {
            continue;
        }
        if let Some(slot) = args.get(rule.slot) {
            let weak = arg_int_literal(slot, values)
                .map(|bits| bits < rule.min_bits)
                .unwrap_or(false);
            if weak {
                out.push(CheckerFinding {
                    provenance,
                    function: ir.name.clone(),
                    rule: rule.rule_id.to_string(),
                    message: rule.message.clone(),
                    params: vec![
                        ("callee", callee_seg.to_string()),
                        ("min_bits", rule.min_bits.to_string()),
                        ("kind", rule.kind.to_string()),
                    ],
                    span,
                    severity: rule.severity.to_string(),
                });
                return;
            }
        }
    }

    // Insecure literal selectors (`{ algorithm: 'none' }` shapes land here
    // once object literals are flattened; for now the string form).
    for rule in &facts.insecure_config_selectors {
        let provenance = Provenance::Spec;
        // Match the full dotted call path (`jwt.verify`) or the callee
        // (`jwtChallenge`); only a *verifier* accepting an insecure
        // algorithm is the violation - token issuers that merely embed the
        // literal (`jwtChallenge(id, req, 'none', ...)`) are harness code.
        let path_lower = full_path.to_ascii_lowercase();
        if !(path_lower.starts_with(rule.prefix.as_str())
            || callee_lower.starts_with(rule.prefix.as_str()))
        {
            continue;
        }
        if !jwt_algorithm_context(&path_lower, &callee_lower, facts) {
            continue;
        }
        for arg in args {
            if let Some(lit) = arg_str_literal(arg, values)
                && rule.selectors.contains(&lit.to_ascii_lowercase())
            {
                out.push(CheckerFinding {
                    provenance,
                    function: ir.name.clone(),
                    rule: rule.rule_id.to_string(),
                    message: rule.message.clone(),
                    params: vec![("callee", callee_seg.to_string()), ("sel", lit.to_string())],
                    span,
                    severity: rule.severity.to_string(),
                });
                return;
            }
        }
    }
}

/// Algorithm-operation qualification for `insecure_jwt_algorithm`: the
/// callee path must hint at an operation whose algorithm choice matters
/// (verify/decode/sign/...), vocabulary from the default pack
/// (`FactTable::jwt_algorithm_hints`) - harness wrappers
/// that merely embed the literal stay silent.
fn jwt_algorithm_context(path: &str, callee: &str, facts: &FactTable) -> bool {
    let matches = |s: &str| facts.jwt_algorithm_hints.iter().any(|h| s.contains(h));
    matches(path) || matches(callee)
}

/// Credential-context qualification for the selector-shape weak-hash rule:
/// the enclosing function name or a parameter name must hint at a
/// credential context (password/secret/token/...). A generic digest
/// utility (`const digest = (data) => createHash('md5')`) is not a KDF
/// shape; credential-named wrappers (`hashPassword(clearText)`) are.
/// Bare weak calls (`md5(data)`) stay unqualified - they are weak by
/// themselves.
fn in_credential_context(ir: &FunctionIR, facts: &FactTable) -> bool {
    let hint_match = |s: &str| {
        let l = s.to_ascii_lowercase();
        facts.credential_context_hints.iter().any(|h| l.contains(h))
    };
    if hint_match(&ir.name) {
        return true;
    }
    ir.parameters.iter().any(|p| {
        ir.var_metadata
            .get(p)
            .and_then(|m| m.source_name.as_deref())
            .is_some_and(hint_match)
    })
}

#[cfg(test)]
/// Assertions lifted from the doc examples of items that are now
/// crate-private; a doctest cannot see them.
mod doc_examples {
    #[test]
    fn doc_example_check_function() {
        use crate::analysis::taint::facts::{FactTable, KeySizeRule};
        use crate::checks::weak_hash::check_function;
        use crate::harness::lower_source;

        let mut facts = FactTable::default();
        facts.key_size_rules.push(KeySizeRule {
            rule_id: "weak_key_size".into(),
            call: "generateKey".into(),
            slot: 1,
            min_bits: 2048,
            kind: "rsa".into(),
            severity: "high".into(),
            message: String::new(),
        });
        let rules = |src: &str| -> Vec<String> {
            let fns = lower_source("t.ts", src, "ts").unwrap();
            check_function(&fns["f"], &facts)
                .into_iter()
                .map(|f| f.rule)
                .collect()
        };

        // A constant below the floor is reported ...
        assert_eq!(
            rules(
                "declare function generateKey(k: string, bits: number): void\nfunction f() { generateKey('rsa', 1024) }"
            ),
            ["weak_key_size"]
        );
        // ... also when it reaches the call through a constant assignment.
        assert_eq!(
            rules(
                "declare function generateKey(k: string, bits: number): void\nfunction f() { const bits = 512; generateKey('rsa', bits) }"
            ),
            ["weak_key_size"]
        );
        // At or above the floor, or not a provable constant: nothing.
        assert!(rules("declare function generateKey(k: string, bits: number): void\nfunction f() { generateKey('rsa', 2048) }").is_empty());
        assert!(rules("declare function generateKey(k: string, bits: number): void\nfunction f(n: number) { generateKey('rsa', n) }").is_empty());
    }
}
