// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

/// Next.js `NextResponse.rewrite` package-scoped to `next/server`.
const NEXTJS_POSITIVE: &str = r#"
import { NextResponse } from 'next/server'
export function GET(request: Request) {
  const url = new URL(request.url).searchParams.get('dest') || '/'
  return NextResponse.rewrite(url)
}
"#;

const NEXTJS_WRONG_ORIGIN: &str = r#"
import { NextResponse } from 'custom-server'
export function GET(request: Request) {
  const url = new URL(request.url).searchParams.get('dest') || '/'
  return NextResponse.rewrite(url)
}
"#;

#[test]
fn nextjs_rewrite_fires_with_next_server_import() {
    let findings = run(NEXTJS_POSITIVE);
    assert!(
        findings.iter().any(|f| f.sink.contains("rewrite")),
        "NextResponse.rewrite with next/server origin must fire; got {findings:?}"
    );
}

#[test]
fn nextjs_rewrite_silent_on_foreign_origin() {
    let findings = run(NEXTJS_WRONG_ORIGIN);
    assert!(
        !findings.iter().any(|f| f.sink.contains("rewrite")),
        "NextResponse.rewrite without next/server origin must stay silent; got {findings:?}"
    );
}

/// Vue Router `navigateTo` package-scoped to `vue-router`.
const VUE_ROUTER_POSITIVE: &str = r#"
import { navigateTo } from 'vue-router'
export function redirectUser(target: string) {
  navigateTo(target)
}
"#;

const VUE_ROUTER_WRONG_ORIGIN: &str = r#"
import { navigateTo } from 'local-navigator'
export function redirectUser(target: string) {
  navigateTo(target)
}
"#;

#[test]
fn vue_router_navigateto_fires_with_vue_router_import() {
    let findings = run(VUE_ROUTER_POSITIVE);
    assert!(
        findings.iter().any(|f| f.sink.contains("navigateTo")),
        "navigateTo with vue-router origin must fire; got {findings:?}"
    );
}

#[test]
fn vue_router_navigateto_silent_on_foreign_origin() {
    let findings = run(VUE_ROUTER_WRONG_ORIGIN);
    assert!(
        !findings.iter().any(|f| f.sink.contains("navigateTo")),
        "navigateTo without vue-router origin must stay silent; got {findings:?}"
    );
}

/// Nuxt / ofetch `$fetch` SSRF sink package-scoped to `ofetch`.
const OFETCH_POSITIVE: &str = r#"
import { $fetch } from 'ofetch'
export async function fetchUser(url: string) {
  return await $fetch(url)
}
"#;

const OFETCH_WRONG_ORIGIN: &str = r#"
import { $fetch } from 'custom-http'
export async function fetchUser(url: string) {
  return await $fetch(url)
}
"#;

#[test]
fn ofetch_sink_fires_with_ofetch_import() {
    let findings = run(OFETCH_POSITIVE);
    assert!(
        findings.iter().any(|f| f.sink.contains("$fetch")),
        "$fetch with ofetch origin must fire; got {findings:?}"
    );
}

#[test]
fn ofetch_sink_silent_on_foreign_origin() {
    let findings = run(OFETCH_WRONG_ORIGIN);
    assert!(
        !findings.iter().any(|f| f.sink.contains("$fetch")),
        "$fetch without ofetch origin must stay silent; got {findings:?}"
    );
}

/// NestJS `@nestjs/typeorm` createQueryBuilder SQL injection sink.
const NESTJS_TYPEORM_POSITIVE: &str = r#"
import { DataSource } from '@nestjs/typeorm'
const ds = new DataSource()
export async function search(query: string) {
  return ds.createQueryBuilder(query)
}
"#;

const NESTJS_TYPEORM_WRONG_ORIGIN: &str = r#"
import { DataSource } from 'custom-repo'
const ds = new DataSource()
export async function search(query: string) {
  return ds.createQueryBuilder(query)
}
"#;

#[test]
fn nestjs_typeorm_fires_with_import() {
    let findings = run(NESTJS_TYPEORM_POSITIVE);
    assert!(
        findings
            .iter()
            .any(|f| f.sink.contains("createQueryBuilder")),
        "createQueryBuilder with @nestjs/typeorm origin must fire; got {findings:?}"
    );
}

#[test]
fn nestjs_typeorm_silent_on_foreign_origin() {
    let findings = run(NESTJS_TYPEORM_WRONG_ORIGIN);
    assert!(
        !findings
            .iter()
            .any(|f| f.sink.contains("createQueryBuilder")),
        "createQueryBuilder without @nestjs/typeorm origin must stay silent; got {findings:?}"
    );
}

/// A sink fact proven for one package arms the same member on a *sibling*
/// package of the same category - and nothing else. The layout, role and
/// label all come from the measured fact, so a MySQL driver's
/// `run_query` is ranked by what SQLite's taught.
#[test]
fn taught_sink_covers_a_sibling_package_of_the_same_category() {
    let mut facts = FactTable::default();
    facts.scoped_sink_signatures.insert(
        ("sqlite3".to_string(), "run_query".to_string()),
        SinkSignature {
            call: "run_query".to_string(),
            package: Some("sqlite3".to_string()),
            dangerous_args: [0].into_iter().collect(),
            binding_args_safe: true,
            idor_keys: Vec::new(),
            role: SinkRole::Execution,
            label: Some("sql".to_string()),
            global_only: false,
            base_kinds: Vec::new(),
        },
    );

    // Sibling driver, same category: same layout, same role, same label.
    let sibling = Some("pymysql");
    assert!(facts.is_sink_call_scoped("run_query", None, sibling, Some("python")));
    assert_eq!(
        facts.role_for_call_scoped("run_query", None, sibling, Some("python")),
        Some(SinkRole::Execution)
    );
    assert_eq!(
        facts.label_for_call_scoped("run_query", None, sibling, Some("python")),
        Some("sql".to_string())
    );
    let armed = facts
        .sink_signature_scoped("run_query", sibling, Some("python"))
        .expect("sibling signature");
    assert_eq!(armed.dangerous_args.len(), 1);

    // A package of a different category does not inherit it, and without
    // a language nothing can be classified.
    assert!(!facts.is_sink_call_scoped("run_query", None, Some("flask"), Some("python")));
    assert!(!facts.is_sink_call_scoped("run_query", None, sibling, None));
}
