// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Corpus-level regression pins for per-slot sink awareness (see
//! `docs/JUICESHOP_BASELINE.md` and the FP-reduction work): the replay
//! gate must never publish a fact that (a) re-alerts the parameterized
//! query binding channel, (b) suppresses the dangerous SQL string slot,
//! or (c) re-promotes validator APIs (`jwt.verify`) to sinks.

use super::prelude::*;

fn builtin() -> (TaintConfig, FactTable) {
    // Production `family_tables` seeds spec -> default pack -> pack
    // language sections; mirror it with the production-shaped helper.
    let all_extensions: Vec<&str> = frensense_lang::all_specs()
        .flat_map(|s| s.extensions().iter().copied())
        .collect();
    tables_from_exts_with_pack(
        all_extensions,
        crate::format::default_pack().learned_facts.as_slice(),
    )
}

fn ts_file(name: &str, source: &str) -> (String, String, String) {
    (name.to_string(), source.to_string(), "ts".to_string())
}

const PARAM_POSITIVE: &str = r#"
import { Pool } from "pg";
const pool = new Pool();
export function getUser (req: any) {
  const id = req.body.id;
  return pool.query("SELECT * FROM users WHERE id = " + id)
}
"#;

const PARAM_NEGATIVE: &str = r#"
import { Pool } from "pg";
const pool = new Pool();
export function getUser (req: any) {
  const id = req.body.id;
  return pool.query("SELECT * FROM users WHERE id = $1", [id])
}
"#;

const JWT_VERIFY: &str = r#"
import jwt from "jsonwebtoken";
const JWT_SECRET = "dev-secret";
export function auth (req: any) {
  const token: string = req.cookies.token;
  return jwt.verify(token, JWT_SECRET)
}
"#;

const CONTROL_SINK: &str = r#"
import { Pool } from "pg";
const pool = new Pool();
export function badSearch (req: any) {
  const q = req.query.q;
  return pool.query("SELECT * FROM items WHERE name = '" + q + "'")
}
"#;

#[test]
fn builtin_table_is_slot_aware() {
    let (_, table) = builtin();

    // Sink facts are language-keyed: look the slot rules up for the
    // language that declared them, not through the shared name space.
    let q = table
        .sink_signature_for_language("query", Some("typescript"))
        .expect("query must be a known TypeScript sink");
    assert!(q.is_dangerous(0), "SQL string slot is dangerous");
    assert!(
        !q.is_dangerous(1),
        "params slot is the safe binding channel"
    );
    assert!(q.is_binding(1));

    let d = table
        .sink_signature_for_language("decrypt", Some("typescript"))
        .expect("decrypt must be a known TypeScript sink");
    assert!(d.is_dangerous(0), "ciphertext slot is dangerous");
    assert!(!d.is_dangerous(1), "key slot must not alert");
}

#[test]
fn jwt_verify_is_a_validator_not_a_sink() {
    let (config, table) = builtin();
    assert!(
        !config.sinks.contains("verify"),
        "verify must not be a configured sink"
    );
    assert!(table.sink_signature("verify").is_none());

    let res = scan::scan(&[ts_file("jwt.ts", JWT_VERIFY)], &config, &table);
    assert!(
        !alerts(&res),
        "jwt.verify(token, secret) must not alert; got {:?}",
        res.findings
            .iter()
            .filter(|f| { f.verdict == BackwardVerdict::Vulnerable && f.alert.is_some() })
            .collect::<Vec<_>>()
    );

    let ctrl = scan::scan(&[ts_file("ctrl.ts", CONTROL_SINK)], &config, &table);
    assert!(alerts(&ctrl), "control injection flow must still alert");
}

#[test]
fn parameterized_query_family_separates() {
    let (config, table) = builtin();
    let pos = scan::scan(
        &[ts_file("pq_positive.ts", PARAM_POSITIVE)],
        &config,
        &table,
    );
    let neg = scan::scan(
        &[ts_file("pq_negative.ts", PARAM_NEGATIVE)],
        &config,
        &table,
    );
    assert!(alerts(&pos), "taint in the SQL slot must alert");
    assert!(
        !alerts(&neg),
        "taint in the params binding channel must not alert"
    );
}

#[test]
fn replay_gate_cannot_override_builtin_slot_facts() {
    let (config, table) = builtin();

    let param = Family {
        id: "parameterized_query".into(),
        positives: vec![ts_file("parameterized_query_positive.ts", PARAM_POSITIVE)],
        negatives: vec![ts_file("parameterized_query_negative.ts", PARAM_NEGATIVE)],
        declared_check_call: None,
        metadata: FamilyMetadata::default(),
    };
    let jwt = Family {
        id: "jwt_validator".into(),
        positives: vec![ts_file("jwt_validator_positive.ts", JWT_VERIFY)],
        negatives: vec![ts_file("jwt_validator_negative.ts", CONTROL_SINK)],
        declared_check_call: None,
        metadata: FamilyMetadata::default(),
    };

    let (learned, published) = extract_facts_with_tables(&[param, jwt], &config, &table);

    let query_fact = published.iter().any(
        |f| matches!(&f.entry, LearnedFactEntry::Sink { call, .. } if call.as_str() == "query"),
    );
    assert!(
        !query_fact,
        "gate must not publish a query sink fact over the built-in slot signature"
    );

    let mut merged = table.clone();
    merged.merge(&learned);
    let pos = scan::scan(
        &[ts_file("pq_positive.ts", PARAM_POSITIVE)],
        &config,
        &merged,
    );
    let neg = scan::scan(
        &[ts_file("pq_negative.ts", PARAM_NEGATIVE)],
        &config,
        &merged,
    );
    assert!(alerts(&pos), "SQL-slot danger must survive fact merge");
    assert!(
        !alerts(&neg),
        "binding-channel safety must survive fact merge"
    );
}
