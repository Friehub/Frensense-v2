// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Presence requirements and package-scope enforcement.

use super::support::*;

/// RequireCall: an audit-log write must accompany the privileged call.
#[test]
fn require_call_policy() {
    let with_log = r#"
export function handler (cmd: string) {
  audit.log(cmd)
  return runTool(cmd)
}
"#;
    let without_log = r#"
export function handler (cmd: string) {
  return runTool(cmd)
}
"#;
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_run_tool_audited".into(),
            when_call: "runTool".into(),
            require: vec![PolicyRequirement::RequireCall {
                any_of: vec!["audit.log".into(), "auditLog".into()],
            }],
            scope: PolicyScope::Function,
            message: "privileged tool call without audit log".into(),
            severity: "warning".into(),
        },
        Provenance::Learned,
    ));
    let hits_no = policy::check_program(&lower(without_log), &facts);
    assert_eq!(hits_no.len(), 1, "unaudited call must fire: {:?}", hits_no);
    let hits_with = policy::check_program(&lower(with_log), &facts);
    assert!(
        hits_with.is_empty(),
        "audited call must stay silent: {:?}",
        hits_with
    );
}

/// NotCall: a token-echo trigger must not co-occur with console.log.
#[test]
fn not_call_policy() {
    let clean = r#"
export function handler (t: string) {
  return renderToken(t)
}
"#;
    let dirty = r#"
export function handler (t: string) {
  console.log(t)
  return renderToken(t)
}
"#;
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_no_token_echo".into(),
            when_call: "renderToken".into(),
            require: vec![PolicyRequirement::NotCall {
                call: "console.log".into(),
            }],
            scope: PolicyScope::Function,
            message: "token echoed to console".into(),
            severity: "critical".into(),
        },
        Provenance::Learned,
    ));
    let hits_clean = policy::check_program(&lower(clean), &facts);
    assert!(hits_clean.is_empty());
    let hits_dirty = policy::check_program(&lower(dirty), &facts);
    assert_eq!(
        hits_dirty.len(),
        1,
        "echoing fn must fire: {:?}",
        hits_dirty
    );
}

/// Module scope: the enforcement helper lives in ANOTHER function of the
/// scanned set; function scope must fire, module scope must stay silent.
#[test]
fn module_scope_sees_sibling_enforcement() {
    let split_pos = r#"
export function handler (cmd: string) {
  return runTool(cmd)
}
export function checkPermission (cmd: string) {
  return cmd.length > 0
}
"#;
    let mut facts_fn = FactTable::default();
    facts_fn.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_run_tool".into(),
            when_call: "runTool".into(),
            require: vec![PolicyRequirement::GuardCall {
                call: "checkPermission".into(),
            }],
            scope: PolicyScope::Function,
            message: "tool executed without policy check".into(),
            severity: "warning".into(),
        },
        Provenance::Learned,
    ));
    let irs = lower(split_pos);
    let hits_fn = policy::check_program(&irs, &facts_fn);
    assert_eq!(
        hits_fn.len(),
        1,
        "function scope cannot see the sibling helper: {:?}",
        hits_fn
    );

    let mut facts_mod = FactTable::default();
    facts_mod.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_run_tool".into(),
            when_call: "runTool".into(),
            require: vec![PolicyRequirement::GuardCall {
                call: "checkPermission".into(),
            }],
            scope: PolicyScope::Module,
            message: "tool executed without policy check".into(),
            severity: "warning".into(),
        },
        Provenance::Learned,
    ));
    let hits_mod = policy::check_program(&irs, &facts_mod);
    assert!(
        hits_mod.is_empty(),
        "module scope must credit the sibling helper: {:?}",
        hits_mod
    );
}

/// Bundle round-trip: a Policy entry decodes through LearnedFactEntry
/// and lands in the fact table.
#[test]
fn bundle_entry_applies_to_table() {
    let mut table = FactTable::default();
    LearnedFactEntry::Policy {
        rule: "policy_run_tool".into(),
        when_call: "runTool".into(),
        require: vec![PolicyRequirement::GuardCall {
            call: "checkPermission".into(),
        }],
        scope: PolicyScope::Module,
        message: "m".into(),
        severity: "warning".into(),
    }
    .apply(&mut table);
    assert_eq!(table.policy_facts.len(), 1);
    LearnedFactEntry::Policy {
        rule: "policy_run_tool".into(),
        when_call: "runTool".into(),
        require: vec![],
        scope: PolicyScope::Function,
        message: "m".into(),
        severity: "warning".into(),
    }
    .apply(&mut table);
    assert_eq!(table.policy_facts.len(), 1, "dedup on (rule, when_call)");
}

/// Positive & negative test for PolicyRequirement::BannedArgLiteral.
#[test]
fn policy_banned_arg_literal_positive_and_negative() {
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_banned_insecure_transport".into(),
            when_call: "initConnection".into(),
            require: vec![PolicyRequirement::BannedArgLiteral {
                slot: 1,
                values: vec!["false".into(), "insecure".into()],
            }],
            scope: PolicyScope::Function,
            message: "Insecure transport option used".into(),
            severity: "critical".into(),
        },
        Provenance::Learned,
    ));

    // Positive sample: slot 1 is banned literal "false"
    let pos_src = r#"
export function connectClient (host: string) {
  return initConnection(host, false);
}
"#;
    let hits_pos = policy::check_program(&lower(pos_src), &facts);
    assert_eq!(
        hits_pos.len(),
        1,
        "banned arg literal must fire on positive sample"
    );
    assert_eq!(hits_pos[0].rule, "policy_banned_insecure_transport");

    // Negative sample: slot 1 is safe literal "true"
    let neg_src = r#"
export function connectClient (host: string) {
  return initConnection(host, true);
}
"#;
    let hits_neg = policy::check_program(&lower(neg_src), &facts);
    assert!(
        hits_neg.is_empty(),
        "safe arg literal must stay silent on negative sample"
    );
}

/// Positive & negative test for PolicyRequirement::RequiredArgLiteral.
#[test]
fn policy_required_arg_literal_positive_and_negative() {
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            package: None,
            rule: "policy_require_secure_algorithm".into(),
            when_call: "signToken".into(),
            require: vec![PolicyRequirement::RequiredArgLiteral {
                slot: 2,
                values: vec!["RS256".into(), "ES256".into()],
            }],
            scope: PolicyScope::Function,
            message: "Must use approved asymmetric signature algorithm".into(),
            severity: "critical".into(),
        },
        Provenance::Learned,
    ));

    // Positive sample: slot 2 uses unapproved algorithm "HS256"
    let pos_src = r#"
export function generateToken (payload: string, key: string) {
  return signToken(payload, key, "HS256");
}
"#;
    let hits_pos = policy::check_program(&lower(pos_src), &facts);
    assert_eq!(
        hits_pos.len(),
        1,
        "unapproved arg literal must violate required arg policy"
    );
    assert_eq!(hits_pos[0].rule, "policy_require_secure_algorithm");

    // Negative sample: slot 2 uses approved algorithm "RS256"
    let neg_src = r#"
export function generateToken (payload: string, key: string) {
  return signToken(payload, key, "RS256");
}
"#;
    let hits_neg = policy::check_program(&lower(neg_src), &facts);
    assert!(
        hits_neg.is_empty(),
        "approved required literal must stay silent on negative sample"
    );
}

/// A presence-only policy (`require` empty) must ALERT whenever the
/// trigger call occurs: the corpus twins proved the call site itself is
/// the vulnerability - the negative avoids the call, it does not guard
/// around it. Regression: rerouting legacy learned checks into the
/// policy evaluator turned empty-require policies permanently silent.
/// Also covers package-scoping end-to-end through [`crate::scan::scan`].
#[test]
fn presence_only_policy_alarms_on_trigger_and_respects_package_scope() {
    use crate::checks::Provenance as CheckProvenance;
    use crate::scan;
    let pos = concat!(
        "import jwt from 'jsonwebtoken';\n",
        "import type { Request, Response } from 'express';\n",
        "\n",
        "function authenticate(req: Request, res: Response) {\n",
        "  const token = req.headers.authorization?.split(' ')[1];\n",
        "  const payload = jwt.decode(token);\n",
        "  req.user = payload;\n",
        "}\n",
    );
    let neg = concat!(
        "import jwt from 'jsonwebtoken';\n",
        "import type { Request, Response } from 'express';\n",
        "\n",
        "function authenticate(req: Request, res: Response) {\n",
        "  const token = req.headers.authorization?.split(' ')[1];\n",
        "  const payload = jwt.verify(token, process.env.JWT_SECRET);\n",
        "  req.user = payload;\n",
        "}\n",
    );
    let pos_files = vec![(
        "ts_jwt_bypass_positive.ts".to_string(),
        pos.to_string(),
        "ts".to_string(),
    )];
    let neg_files = vec![(
        "ts_jwt_bypass_negative.ts".to_string(),
        neg.to_string(),
        "ts".to_string(),
    )];
    let mk = |package: Option<&str>| {
        let mut facts = FactTable::default();
        facts.policy_facts.push((
            PolicyFact {
                rule: "policy_decode".into(),
                when_call: "decode".into(),
                require: vec![],
                scope: PolicyScope::Function,
                message: "probe".into(),
                severity: "critical".into(),
                package: package.map(|s| s.to_string()),
            },
            CheckProvenance::Learned,
        ));
        facts
    };

    // Presence-only, unscoped: fires on the positive twin only.
    let hits = policy::check_program(&lower(pos), &mk(None));
    assert_eq!(
        hits.len(),
        1,
        "presence-only policy must alert on the trigger call: {:?}",
        hits
    );
    assert!(policy::check_program(&lower(neg), &mk(None)).is_empty());

    // Package-scoped through the full scan(): fires when the file
    // imports the declared package, silent under an unrelated scope.
    let scan_pos = scan::scan(
        &pos_files,
        &crate::analysis::taint::config::TaintConfig::default(),
        &mk(Some("jsonwebtoken")),
    );
    assert!(
        !scan_pos.checker.is_empty(),
        "scoped presence-only policy must fire on the importing file: {:?}",
        scan_pos.checker
    );
    let scan_miss = scan::scan(
        &pos_files,
        &crate::analysis::taint::config::TaintConfig::default(),
        &mk(Some("unrelated-pkg")),
    );
    assert!(
        scan_miss.checker.is_empty(),
        "scoped policy must stay silent when the package is not imported: {:?}",
        scan_miss.checker
    );
    let scan_neg = scan::scan(
        &neg_files,
        &crate::analysis::taint::config::TaintConfig::default(),
        &mk(Some("jsonwebtoken")),
    );
    assert!(scan_neg.checker.is_empty());
}

#[test]
fn package_scoped_policy_rejects_unrelated_local_same_name() {
    use crate::scan;

    let source = concat!(
        "import jwt from 'jsonwebtoken';\n",
        "function decode(value: string) { return value; }\n",
        "function authenticate() { decode('not-jwt'); }\n",
    );
    let files = vec![(
        "local_decode.ts".to_string(),
        source.to_string(),
        "ts".to_string(),
    )];
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            rule: "policy_decode".into(),
            when_call: "decode".into(),
            require: vec![],
            scope: PolicyScope::Function,
            message: "JWT decode requires verification".into(),
            severity: "critical".into(),
            package: Some("jsonwebtoken".to_string()),
        },
        crate::checks::Provenance::Learned,
    ));

    let result = scan::scan(
        &files,
        &crate::analysis::taint::config::TaintConfig::default(),
        &facts,
    );
    assert!(
        result.checker.is_empty(),
        "a local decode must not inherit jsonwebtoken policy semantics: {:?}",
        result.checker
    );
}

#[test]
fn package_scoped_policy_rejects_other_receiver_with_same_method() {
    use crate::scan;

    let source = concat!(
        "import { decode } from 'jsonwebtoken';\n",
        "function authenticate(utils: any) { utils.decode('not-jwt'); }\n",
    );
    let files = vec![(
        "other_receiver.ts".to_string(),
        source.to_string(),
        "ts".to_string(),
    )];
    let mut facts = FactTable::default();
    facts.policy_facts.push((
        PolicyFact {
            rule: "policy_decode".into(),
            when_call: "decode".into(),
            require: vec![],
            scope: PolicyScope::Function,
            message: "JWT decode requires verification".into(),
            severity: "critical".into(),
            package: Some("jsonwebtoken".to_string()),
        },
        crate::checks::Provenance::Learned,
    ));

    let result = scan::scan(
        &files,
        &crate::analysis::taint::config::TaintConfig::default(),
        &facts,
    );
    assert!(
        result.checker.is_empty(),
        "a different receiver must not inherit jsonwebtoken policy semantics: {:?}",
        result.checker
    );
}
