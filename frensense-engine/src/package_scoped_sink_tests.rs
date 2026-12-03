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

    mod framework_tests;
    mod origin_tests;
    mod prisma_tests;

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
