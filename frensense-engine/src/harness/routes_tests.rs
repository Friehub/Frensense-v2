// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Route metadata attachment tests: middleware guards, decorators, Next.js.

use super::lower_source_with_facts;
use crate::analysis::taint::facts::seeded_tables;

fn lower_ts(
    path: &str,
    src: &str,
) -> rustc_hash::FxHashMap<String, crate::ir::function::FunctionIR> {
    let (_, facts) = seeded_tables(["ts"]);
    lower_source_with_facts(path, src, "ts", Some(&facts)).unwrap()
}

#[test]
fn middleware_argument_does_not_own_route_metadata() {
    let src = r#"
        declare const app: any;
        function requireAuth(req: any, res: any, next: any) { next(); }
        function listUsers(req: any, res: any) { res.end(); }
        app.post("/users", requireAuth, listUsers);
    "#;
    let fns = lower_ts("t.ts", src);
    assert!(
        fns["requireAuth"].route_paths.is_empty(),
        "middleware must not be a route target: {:?}",
        fns["requireAuth"].route_paths
    );
    assert_eq!(fns["listUsers"].route_paths, vec!["POST /users"]);
    assert!(
        fns["listUsers"]
            .entry_guards
            .iter()
            .any(|g| g.eq_ignore_ascii_case("requireAuth")),
        "middleware becomes an entry guard: {:?}",
        fns["listUsers"].entry_guards
    );
}

#[test]
fn router_use_guard_applies_only_to_later_routes_on_same_receiver() {
    let src = r#"
        declare const router: any;
        declare const app: any;
        declare function requireAuth(req: any, res: any, next: any): void;
        function listA(req: any, res: any) {}
        function listB(req: any, res: any) {}
        router.use(requireAuth);
        router.get("/a", listA);
        app.get("/b", listB);
    "#;
    let fns = lower_ts("t.ts", src);
    assert!(
        fns["listA"]
            .entry_guards
            .iter()
            .any(|g| g.eq_ignore_ascii_case("requireAuth")),
        "later route on guarded router inherits middleware: {:?}",
        fns["listA"].entry_guards
    );
    assert!(
        !fns["listB"]
            .entry_guards
            .iter()
            .any(|g| g.eq_ignore_ascii_case("requireAuth")),
        "route on another receiver stays unguarded: {:?}",
        fns["listB"].entry_guards
    );
}

#[test]
fn nestjs_decorators_attach_only_to_the_next_method() {
    let src = r#"
        declare const db: any;
        class UsersController {
            @UseGuards(AuthGuard)
            @Get(":id")
            findOne(@Param("id") id: string) { return db.findOne({ _id: id }); }

            @Get("all")
            findAll() { return db.findAll(); }
        }
    "#;
    let fns = lower_ts("t.ts", src);
    assert_eq!(fns["findOne"].route_paths, vec!["GET :id"]);
    assert!(
        fns["findOne"].entry_guards.iter().any(|g| g == "AuthGuard"),
        "decorator identifier argument becomes an entry guard: {:?}",
        fns["findOne"].entry_guards
    );
    assert_eq!(fns["findAll"].route_paths, vec!["GET all"]);
    assert!(
        !fns["findAll"].entry_guards.iter().any(|g| g == "AuthGuard"),
        "preceding method decorator must not leak: {:?}",
        fns["findAll"].entry_guards
    );
}

#[test]
fn nextjs_static_and_pages_routes_get_paths() {
    let fns = lower_ts(
        "app/api/users/route.ts",
        "export function GET() { return 1; }",
    );
    assert_eq!(fns["GET"].route_paths, vec!["GET /api/users"]);

    let fns = lower_ts(
        "pages/api/users/[id].ts",
        "export default function handler(req: any, res: any) { res.end(); }",
    );
    assert!(
        fns.values().any(|ir| ir.route_paths == vec!["ANY /api/users/:id"]
            && ir.route_params == vec!["id"]),
        "pages/api route path and param: {:?}",
        fns.values()
            .map(|ir| (&ir.name, &ir.route_paths, &ir.route_params))
            .collect::<Vec<_>>()
    );
}
