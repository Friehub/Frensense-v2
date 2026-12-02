// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Package-scoped sink facts: a framework sink installed under a package
//! (`@prisma/client`) must fire only when the caller's import origin
//! resolves to that package, and stay silent otherwise.
//!
//! Triplets:
//! 1. import + factory singleton (`new PrismaClient()`) arms `@prisma/client`,
//!    fires (the legitimate Prisma raw-SQL shape).
//! 2. no import, unrelated receiver object, silent (the false-positive
//!    class package scoping exists to close).
//! 3. wrong-package import (`database-js` lookalike), silent (origin
//!    mismatch must not fall back to another package's scoped fact).

#[cfg(test)]
#[allow(clippy::module_inception)] // test file convention: module name repeats parent path segment
pub(crate) mod package_scoped_sink_tests {
    use crate::analysis::taint::facts::{FactTable, SinkSignature, seeded_tables};
    use crate::analysis::taint::role::SinkRole;
    use crate::scan::{prepare, scan_prepared};

    /// The legitimate shape: `@prisma/client` imported, client constructed,
    /// tainted input interpolated into `$queryRawUnsafe`.
    const PRISMA_POSITIVE: &str = r#"
import { PrismaClient } from '@prisma/client'
const prisma = new PrismaClient()
export async function bad(email: string) {
  await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`)
}
"#;

    /// Same method name, but the receiver is an unrelated local object and
    /// no `@prisma/client` import exists: the call name stays inert.
    const UNRELATED_RECEIVER: &str = r#"
declare const helper: any
export async function fine(email: string) {
  await helper.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`)
}
"#;

    /// An import from a DIFFERENT package with the same method name: the
    /// origin mismatch must not fall back to `@prisma/client`'s scoped fact.
    const WRONG_PACKAGE: &str = r#"
import { thing } from 'some-other-package'
export async function fine(email: string) {
  await thing.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`)
}
"#;

    /// Prisma's tagged-template form parameterizes the interpolations at the
    /// driver: the legitimate shape, not a sink. Only the `Unsafe` variants
    /// (plus `sql.raw`) take a buildable string. Declaring `$queryRaw` as a
    /// scoped sink reintroduces the tagged-template false positive.
    const TAGGED_TEMPLATE: &str = r#"
import { PrismaClient } from '@prisma/client'
const prisma = new PrismaClient()
export async function fine(id: string) {
  await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`
}
"#;

    fn run(src: &str) -> Vec<crate::analysis::taint::engine::SinkFinding> {
        let files = vec![("test.ts".to_string(), src.to_string(), "ts".to_string())];
        let (config, facts) = seeded_tables(["ts"]);
        let prepared = prepare(&files).expect("prepare");
        scan_prepared(&prepared, &config, &facts).findings
    }

    fn run_files(files: &[(&str, &str, &str)]) -> Vec<crate::analysis::taint::engine::SinkFinding> {
        let files: Vec<(String, String, String)> = files
            .iter()
            .map(|(p, s, e)| (p.to_string(), s.to_string(), e.to_string()))
            .collect();
        let (config, facts) = seeded_tables(["ts"]);
        let prepared = prepare(&files).expect("prepare");
        scan_prepared(&prepared, &config, &facts).findings
    }

    fn has_raw_finding(findings: &[crate::analysis::taint::engine::SinkFinding]) -> bool {
        findings.iter().any(|f| f.sink.contains("queryRawUnsafe"))
    }

    fn run_js(src: &str) -> Vec<crate::analysis::taint::engine::SinkFinding> {
        let files = vec![("test.js".to_string(), src.to_string(), "js".to_string())];
        let (config, facts) = seeded_tables(["js"]);
        let prepared = prepare(&files).expect("prepare");
        scan_prepared(&prepared, &config, &facts).findings
    }

    fn has_revalidate_finding(findings: &[crate::analysis::taint::engine::SinkFinding]) -> bool {
        findings.iter().any(|f| f.sink.contains("revalidatePath"))
    }

    // ---- the #241 flip, on a name the pack declares BOTH bare and scoped ----
    //
    // `revalidatePath` is a bare sink in the pack (`JS_SINK_NAMES`) and a
    // package-scoped row for `next/cache`. The four bodies below differ only in
    // what the call site's origin resolves to, so the fact layer is the only
    // thing that can tell them apart.
    //
    // Before the origin model, a resolved origin that merely missed the fact
    // fell back to the bare name: every one of them fired, so scoping a pack
    // row changed nothing and `fast-cache` (a different package with the same
    // method name) was a false positive. Now only the two recall-safe rows fire.

    /// Own origin: the fact's package. Must fire (the recall this pair keeps).
    const REVALIDATE_OWN_ORIGIN: &str = r#"
const { revalidatePath } = require('next/cache');

function handler(req, res) {
  return revalidatePath(req.query.path);
}
"#;

    /// A *different* package with the same method name. The origin is known
    /// and it is not `next/cache`: must stay silent. This is the row that
    /// flips from firing to silent with the origin model.
    const REVALIDATE_OTHER_ORIGIN: &str = r#"
const { revalidatePath } = require('fast-cache');

function handler(req, res) {
  return revalidatePath(req.query.path);
}
"#;

    /// The program's own module, reached through a relative specifier. It is
    /// not a package, so the origin stays unknown and the bare twin still
    /// arms: a local wrapper around the framework call must not be silenced.
    const REVALIDATE_LOCAL_ORIGIN: &str = r#"
const cache = require('./cache');

function handler(req, res) {
  return cache.revalidatePath(req.query.path);
}
"#;

    /// No import at all: origin unknown, universal fact applies (recall).
    const REVALIDATE_NO_ORIGIN: &str = r#"
function handler(req, res) {
  return revalidatePath(req.query.path);
}
"#;

    #[test]
    fn scoped_name_fires_under_its_own_package_origin() {
        let findings = run_js(REVALIDATE_OWN_ORIGIN);
        assert!(
            has_revalidate_finding(&findings),
            "next/cache's revalidatePath must fire; got {findings:?}"
        );
    }

    #[test]
    fn scoped_name_is_silent_under_a_different_package_origin() {
        let findings = run_js(REVALIDATE_OTHER_ORIGIN);
        assert!(
            !has_revalidate_finding(&findings),
            "a resolved origin that is not next/cache must not arm the bare twin; got {findings:?}"
        );
    }

    #[test]
    fn scoped_name_fires_when_the_origin_is_the_programs_own_module() {
        let findings = run_js(REVALIDATE_LOCAL_ORIGIN);
        assert!(
            has_revalidate_finding(&findings),
            "a relative import is not a package: unknown origin keeps the bare twin; got {findings:?}"
        );
    }

    /// The real driver package, not the framework adapter the fact names: the
    /// language classifies both as NoSQL, so the fact generalises to the
    /// driver it wraps. Without the category the origin is a *resolved
    /// different* package and the call would go silent.
    ///
    /// `find` is also an IDOR finder, so the payload is an identity payload
    /// (a scalar filter is gated out by the identity-shape rule, unchanged by
    /// the #242 conversion).
    const FIND_SIBLING_PACKAGE: &str = r#"
const mongoose = require('mongoose');

function handler(req, res) {
  return mongoose.find({ _id: req.query.q });
}
"#;

    /// A receiver merely *named* like a declared package (`nuxt` is a scoped
    /// package key; here the binding is a local factory result): the origin is
    /// the receiver's spelling, not resolution, so it may arm a fact by name
    /// but must never suppress one - the bare twin still applies. The same
    /// body with a *resolved* different package is the silent row above.
    const INFERRED_ORIGIN: &str = r#"
function makeClient() {
  return {};
}

function handler(req, res) {
  const nuxt = makeClient();
  return nuxt.revalidatePath(req.query.path);
}
"#;

    fn has_find_finding(findings: &[crate::analysis::taint::engine::SinkFinding]) -> bool {
        findings
            .iter()
            .any(|f| f.sink.contains("find") && f.alert.is_some())
    }

    /// The native driver chain, no model layer: the receiver resolves through
    /// the `mongodb` import, so the scoped fact arms.
    const FIND_NATIVE_MONGODB: &str = r#"
import { MongoClient } from 'mongodb';

function handler(req, res) {
  const client = new MongoClient('mongodb://localhost');
  return client.db('app').collection('users').findOne({ _id: req.query.q });
}
"#;

    /// A plain array's `find` is the false positive this conversion exists to
    /// close: no import, no package origin, no sink.
    const FIND_ARRAY_RECEIVER: &str = r#"
function handler(req, res) {
  const items = [{ id: 'a' }];
  return items.find((item) => item.id === req.query.q);
}
"#;

    /// A resolved origin that is another package: lodash's `find` is a
    /// collection helper, not a query.
    const FIND_LODASH: &str = r#"
import _ from 'lodash';

function handler(req, res) {
  return _.find([], { id: req.query.q });
}
"#;

    #[test]
    fn scoped_name_fires_for_a_sibling_package_of_the_same_category() {
        let findings = run_js(FIND_SIBLING_PACKAGE);
        assert!(
            has_find_finding(&findings),
            "mongoose is the driver @nestjs/mongoose wraps; the fact must generalise; got {findings:?}"
        );
    }

    #[test]
    fn scoped_finder_fires_with_native_mongodb_origin() {
        let findings = run(FIND_NATIVE_MONGODB);
        assert!(
            has_find_finding(&findings),
            "the native mongodb driver must arm the scoped finder; got {findings:?}"
        );
    }

    #[test]
    fn scoped_finder_is_silent_on_an_array_receiver() {
        let findings = run_js(FIND_ARRAY_RECEIVER);
        assert!(
            !has_find_finding(&findings),
            "Array.prototype.find must not be a sink; got {findings:?}"
        );
    }

    #[test]
    fn scoped_finder_is_silent_on_a_resolved_other_package() {
        let findings = run(FIND_LODASH);
        assert!(
            !has_find_finding(&findings),
            "lodash's find resolves to another package and must stay silent; got {findings:?}"
        );
    }

    // ---- the rest of the Mongo finder family (#242) ----
    //
    // `findOneAndUpdate`/`findOneAndDelete`/`findOneAndReplace` and the two
    // generic names `count`/`update` were the last bare Mongo verbs. Each body
    // below is the driver shape with an identity payload, so the only thing
    // separating armed from silent is whether the call's origin resolves to
    // the driver that defines the query.

    fn fires(findings: &[crate::analysis::taint::engine::SinkFinding], call: &str) -> bool {
        findings.iter().any(|f| {
            let last = f.sink.rsplit('.').next().unwrap_or(f.sink.as_str());
            last == call && f.alert.is_some()
        })
    }

    const FIND_ONE_AND_UPDATE_MONGOOSE: &str = r#"
import mongoose from 'mongoose';

function handler(req, res) {
  return mongoose.findOneAndUpdate({ _id: req.query.id }, { name: 'x' });
}
"#;

    const FIND_ONE_AND_DELETE_MONGOOSE: &str = r#"
import mongoose from 'mongoose';

function handler(req, res) {
  return mongoose.findOneAndDelete({ _id: req.query.id });
}
"#;

    const FIND_ONE_AND_REPLACE_MONGOOSE: &str = r#"
import mongoose from 'mongoose';

function handler(req, res) {
  return mongoose.findOneAndReplace({ _id: req.query.id }, { name: 'x' });
}
"#;

    /// `count` on the native driver chain: the receiver resolves through the
    /// `mongodb` import, so the scoped fact arms.
    const COUNT_NATIVE_MONGODB: &str = r#"
import { MongoClient } from 'mongodb';

function handler(req, res) {
  const client = new MongoClient('mongodb://localhost');
  return client.db('app').collection('users').count({ _id: req.query.id });
}
"#;

    /// `update` (deprecated but still shipped) on the same chain.
    const UPDATE_NATIVE_MONGODB: &str = r#"
import { MongoClient } from 'mongodb';

function handler(req, res) {
  const client = new MongoClient('mongodb://localhost');
  return client.db('app').collection('users').update({ _id: req.query.id }, { name: 'x' });
}
"#;

    /// A local helper object carrying every converted method name. No import,
    /// no package origin: the everyday `count`/`update` false positive this
    /// conversion exists to close.
    const LOCAL_HELPER_RECEIVER: &str = r#"
function makeStore() {
  return { count() {}, update() {}, findOneAndUpdate() {} };
}

function handler(req, res) {
  const store = makeStore();
  store.count({ _id: req.query.id });
  store.update({ _id: req.query.id }, {});
  store.findOneAndUpdate({ _id: req.query.id }, {});
  return null;
}
"#;

    /// lodash ships `update` as a collection helper: a resolved origin from
    /// another package must not inherit the driver's fact.
    const LODASH_UPDATE: &str = r#"
import _ from 'lodash';

function handler(req, res) {
  return _.update({}, 'a.b', () => req.query.id);
}
"#;

    #[test]
    fn converted_single_record_verbs_fire_under_their_driver() {
        for (src, call) in [
            (FIND_ONE_AND_UPDATE_MONGOOSE, "findOneAndUpdate"),
            (FIND_ONE_AND_DELETE_MONGOOSE, "findOneAndDelete"),
            (FIND_ONE_AND_REPLACE_MONGOOSE, "findOneAndReplace"),
            (COUNT_NATIVE_MONGODB, "count"),
            (UPDATE_NATIVE_MONGODB, "update"),
        ] {
            let findings = run(src);
            assert!(
                fires(&findings, call),
                "{call} under its driver must fire; got {findings:?}"
            );
        }
    }

    #[test]
    fn converted_verbs_are_silent_on_a_local_helper_receiver() {
        let findings = run_js(LOCAL_HELPER_RECEIVER);
        for call in ["count", "update", "findOneAndUpdate"] {
            assert!(
                !fires(&findings, call),
                "a local helper's {call} must not be a sink; got {findings:?}"
            );
        }
    }

    #[test]
    fn converted_update_is_silent_on_a_resolved_other_package() {
        let findings = run_js(LODASH_UPDATE);
        assert!(
            !fires(&findings, "update"),
            "lodash's update resolves to another package and must stay silent; got {findings:?}"
        );
    }

    #[test]
    fn inferred_origin_does_not_suppress_a_bare_twin() {
        let findings = run_js(INFERRED_ORIGIN);
        assert!(
            has_revalidate_finding(&findings),
            "a receiver named like a package is a guess, not an origin: it must not suppress; got {findings:?}"
        );
    }

    #[test]
    fn scoped_name_fires_when_no_origin_resolves() {
        let findings = run_js(REVALIDATE_NO_ORIGIN);
        assert!(
            has_revalidate_finding(&findings),
            "unknown origin keeps the recall-safe fallback; got {findings:?}"
        );
    }

    #[test]
    fn scoped_sink_fires_with_prisma_import_origin() {
        let findings = run(PRISMA_POSITIVE);
        assert!(
            has_raw_finding(&findings),
            "the Prisma raw-unsafe query with import origin must fire; got {findings:?}"
        );
    }

    #[test]
    fn scoped_sink_is_silent_on_unrelated_receiver() {
        let findings = run(UNRELATED_RECEIVER);
        assert!(
            !has_raw_finding(&findings),
            "an unrelated receiver with the same method name must stay silent; got {findings:?}"
        );
    }

    /// The barrel re-export is the shape that used to lose provenance: the
    /// importing file's specifier is `./lib/prisma`, a local file, so the
    /// package origin only exists if the re-export chain carries it.
    const PRISMA_BARREL: &str = "export { PrismaClient } from '@prisma/client';\n";
    const NAMESPACE_BARREL: &str = "export * as prisma from '@prisma/client';\n";
    const LOOKALIKE_BARREL: &str = "export { PrismaClient } from 'database-js';\n";

    const APP_VIA_BARREL: &str = r#"
import { PrismaClient } from './lib/prisma'
const prisma = new PrismaClient()
export async function bad(req: any) {
  const email = req.query.email
  await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`)
}
"#;

    const NAMESPACE_HELPER: &str = r#"
import { PrismaClient } from '@prisma/client'
const prisma = new PrismaClient()
export async function runQuery(email: string) {
  return prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`)
}
"#;

    const APP_VIA_NAMESPACE_HELPER: &str = r#"
import * as db from './lib/db'
export async function bad(req: any) {
  await db.runQuery(req.query.email)
}
"#;

    const APP_VIA_NAMESPACE_BARREL: &str = r#"
import { prisma } from './lib/prisma'
export async function bad(req: any) {
  const email = req.query.email
  await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`)
}
"#;

    #[test]
    fn scoped_sink_fires_through_a_barrel_reexport() {
        let findings = run_files(&[
            ("lib/prisma.ts", PRISMA_BARREL, "ts"),
            ("app.ts", APP_VIA_BARREL, "ts"),
        ]);
        assert!(
            findings.iter().any(|f| f.sink.contains("queryRawUnsafe")
                && f.verdict == crate::analysis::taint::engine::BackwardVerdict::Vulnerable),
            "a scoped sink reached through a local barrel re-export must fire; got {findings:?}"
        );
    }

    /// `export * as ns from "<pkg>"` publishes the module, not a member
    /// called `ns`, so a call through the binding is a call on the package
    /// and the package-scoped fact must reach it.
    #[test]
    fn scoped_sink_fires_through_a_namespace_reexport() {
        let findings = run_files(&[
            ("lib/prisma.ts", NAMESPACE_BARREL, "ts"),
            ("app.ts", APP_VIA_NAMESPACE_BARREL, "ts"),
        ]);
        assert!(
            findings.iter().any(|f| f.sink.contains("queryRawUnsafe")
                && f.verdict == crate::analysis::taint::engine::BackwardVerdict::Vulnerable),
            "a scoped sink reached through `export * as` must fire; got {findings:?}"
        );
    }

    /// The same barrel shape must not launder a foreign package into the
    /// scoped fact: the origin carried is `database-js`, not "the file".
    #[test]
    fn barrel_reexport_carries_the_foreign_origin_not_the_file() {
        let findings = run_files(&[
            ("lib/prisma.ts", LOOKALIKE_BARREL, "ts"),
            ("app.ts", APP_VIA_BARREL, "ts"),
        ]);
        assert!(
            !findings.iter().any(|f| f.sink.contains("queryRawUnsafe")
                && f.verdict == crate::analysis::taint::engine::BackwardVerdict::Vulnerable),
            "a lookalike package reached through a barrel must stay silent; got {findings:?}"
        );
    }

    /// A call through a namespace binding is program code, not a library
    /// call: taint entering the module helper's parameter reaches the sink
    /// inside it.
    #[test]
    fn taint_flows_into_a_namespace_module_helper() {
        let findings = run_files(&[
            ("lib/db.ts", NAMESPACE_HELPER, "ts"),
            ("app.ts", APP_VIA_NAMESPACE_HELPER, "ts"),
        ]);
        assert!(
            findings.iter().any(|f| f.sink.contains("queryRawUnsafe")
                && f.verdict == crate::analysis::taint::engine::BackwardVerdict::Vulnerable),
            "taint passed through `import * as db` must reach the helper's sink; got {findings:?}"
        );
    }

    #[test]
    fn scoped_sink_is_silent_on_wrong_package_origin() {
        let findings = run(WRONG_PACKAGE);
        assert!(
            !has_raw_finding(&findings),
            "an origin from a different package must not inherit the scoped fact; got {findings:?}"
        );
    }

    #[test]
    fn scoped_sink_is_silent_on_tagged_template() {
        let findings = run(TAGGED_TEMPLATE);
        assert!(
            !findings.iter().any(|f| f.sink.contains("queryRaw")),
            "parameterized `$queryRaw` tagged template must stay silent; got {findings:?}"
        );
    }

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

    /// The origin of a call written on a local helper's result.
    ///
    /// `c = acme_db2.connect(); c.execute_raw(t)` already armed the scoped
    /// fact, and `get_conn().execute_raw(t)` did not: the receiver is a local
    /// call, and a local name is not an import. The helper's `return` is where
    /// the package lives, so the chain has to cross the call boundary.
    mod helper_return_origin {
        use crate::analysis::taint::facts::{FactTable, SinkSignature, seeded_tables};
        use crate::analysis::taint::role::SinkRole;
        use crate::scan::{prepare, scan_prepared};

        fn scoped_facts() -> FactTable {
            let mut facts = FactTable::default();
            facts.scoped_sink_signatures.insert(
                ("acme_db2".to_string(), "execute_raw".to_string()),
                SinkSignature {
                    call: "execute_raw".to_string(),
                    package: Some("acme_db2".to_string()),
                    dangerous_args: [0].into_iter().collect(),
                    binding_args_safe: false,
                    idor_keys: Vec::new(),
                    role: SinkRole::Execution,
                    label: Some("sql".to_string()),
                    global_only: false,
                    base_kinds: Vec::new(),
                },
            );
            facts
        }

        fn flags(src: &str) -> bool {
            let files = vec![("t.py".to_string(), src.to_string(), "py".to_string())];
            let (mut config, _) = seeded_tables(["py"]);
            config.sources.insert("request.args.get".to_string());
            let facts = scoped_facts();
            let prepared = prepare(&files).expect("prepare");
            scan_prepared(&prepared, &config, &facts)
                .findings
                .iter()
                .any(|f| f.sink.contains("execute_raw"))
        }

        const DIRECT: &str = r#"
import acme_db2
def h(request):
    t = request.args.get('q')
    c = acme_db2.connect()
    return c.execute_raw(t)
"#;

        const VIA_HELPER: &str = r#"
import acme_db2
def get_conn():
    return acme_db2.connect()
def h(request):
    t = request.args.get('q')
    return get_conn().execute_raw(t)
"#;

        const OTHER_PACKAGE_HELPER: &str = r#"
import other_db
def get_conn():
    return other_db.connect()
def h(request):
    t = request.args.get('q')
    return get_conn().execute_raw(t)
"#;

        #[test]
        fn a_direct_client_receiver_still_arms_the_scoped_sink() {
            assert!(flags(DIRECT), "the direct shape must keep firing");
        }

        #[test]
        fn a_helper_that_returns_the_client_keeps_the_origin() {
            assert!(
                flags(VIA_HELPER),
                "a helper returning acme_db2.connect() must keep the receiver's origin"
            );
        }

        #[test]
        fn a_helper_returning_another_package_stays_quiet() {
            assert!(
                !flags(OTHER_PACKAGE_HELPER),
                "other_db.connect() must not borrow acme_db2's scoped fact"
            );
        }
    }
}
