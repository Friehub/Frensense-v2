// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub

//! Route authentication coverage probes for TypeScript HTTP handlers.

use super::*;

fn route_auth_rules(res: &ScanResult) -> Vec<&str> {
    res.checker
        .iter()
        .filter(|f| f.rule == crate::checks::route_auth::RULE)
        .map(|f| f.rule.as_str())
        .collect()
}

fn fires(res: &ScanResult) -> bool {
    !route_auth_rules(res).is_empty()
}

#[test]
fn probe_route_auth_01_unguarded_sensitive_route_fires() {
    let src = r#"
        declare const app: any;
        declare const db: any;
        app.post("/users", async (req: any, res: any) => {
            const user = await db.create(req.body);
            res.json(user);
        });
    "#;
    assert!(fires(&scan_ts(src)), "unguarded POST /users must fire");
}

#[test]
fn probe_route_auth_02_body_branch_guard_is_effective() {
    let src = r#"
        declare const app: any;
        declare const db: any;
        app.delete("/users/:id", async (req: any, res: any) => {
            if (!req.user) return res.sendStatus(401);
            await db.deleteOne({ _id: req.params.id });
            res.json({ ok: true });
        });
    "#;
    assert!(!fires(&scan_ts(src)), "auth guard branch dominates action");
}

#[test]
fn probe_route_auth_03_guard_after_action_does_not_cover() {
    let src = r#"
        declare const app: any;
        declare const db: any;
        app.delete("/users/:id", async (req: any, res: any) => {
            await db.deleteOne({ _id: req.params.id });
            if (!req.user) return res.sendStatus(401);
            res.json({ ok: true });
        });
    "#;
    assert!(fires(&scan_ts(src)), "guard after the action is too late");
}

#[test]
fn probe_route_auth_04_guard_without_reject_exit_does_not_cover() {
    let src = r#"
        declare const app: any;
        declare const db: any;
        app.delete("/users/:id", async (req: any, res: any) => {
            if (!req.user) { console.log("anonymous"); }
            await db.deleteOne({ _id: req.params.id });
            res.json({ ok: true });
        });
    "#;
    assert!(
        fires(&scan_ts(src)),
        "guard branch without exit is not a guard"
    );
}

#[test]
fn probe_route_auth_05_non_auth_condition_does_not_cover() {
    let src = r#"
        declare const app: any;
        declare const db: any;
        app.delete("/users/:id", async (req: any, res: any) => {
            if (!req.body.force) return res.sendStatus(400);
            await db.deleteOne({ _id: req.params.id });
            res.json({ ok: true });
        });
    "#;
    assert!(
        fires(&scan_ts(src)),
        "non-auth condition is not an auth guard"
    );
}

#[test]
fn probe_route_auth_06_middleware_argument_is_an_entry_guard() {
    let src = r#"
        declare const app: any;
        declare const db: any;
        declare function requireAuth(req: any, res: any, next: any): void;
        app.post("/users", requireAuth, async (req: any, res: any) => {
            const user = await db.create(req.body);
            res.json(user);
        });
    "#;
    assert!(!fires(&scan_ts(src)), "route middleware guards the handler");
}

#[test]
fn probe_route_auth_07_router_use_guards_later_routes() {
    let src = r#"
        import express from "express";
        const router = express.Router();
        declare function requireAuth(req: any, res: any, next: any): void;
        declare const db: any;
        router.use(requireAuth);
        router.get("/users/:id", async (req: any, res: any) => {
            const user = await db.findOne({ _id: req.params.id });
            res.json(user);
        });
    "#;
    assert!(!fires(&scan_ts(src)), "router.use guards later routes");
}

#[test]
fn probe_route_auth_08_router_use_does_not_guard_other_receiver() {
    let src = r#"
        declare const router: any;
        declare const publicRouter: any;
        declare const db: any;
        declare function requireAuth(req: any, res: any, next: any): void;
        router.use(requireAuth);
        publicRouter.get("/users/:id", async (req: any, res: any) => {
            const user = await db.findOne({ _id: req.params.id });
            res.json(user);
        });
    "#;
    assert!(
        fires(&scan_ts(src)),
        "guard on another router must not apply"
    );
}

#[test]
fn probe_route_auth_09_nestjs_use_guards_targets_next_method_only() {
    let guarded = r#"
        declare const db: any;
        class UsersController {
            @UseGuards(AuthGuard)
            @Get(":id")
            findOne(@Param("id") id: string) { return db.findOne({ _id: id }); }
        }
    "#;
    assert!(
        !fires(&scan_ts(guarded)),
        "NestJS @UseGuards guards findOne"
    );

    let mixed = r#"
        declare const db: any;
        class UsersController {
            @UseGuards(AuthGuard)
            @Get(":id")
            findOne(@Param("id") id: string) { return db.findOne({ _id: id }); }

            @Get("all")
            findAll() { return db.findAll(); }
        }
    "#;
    let res = scan_ts(mixed);
    assert!(fires(&res), "the unguarded NestJS method must fire");
}

#[test]
fn probe_route_auth_10_nextjs_static_and_dynamic_routes() {
    let unguarded = r#"
        declare const db: any;
        export async function GET(req: any) {
            const users = await db.findAll();
            return Response.json(users);
        }
    "#;
    let res = scan_files(&[("app/api/users/route.ts", unguarded, "ts")]);
    assert!(fires(&res), "static Next.js GET with DB query must fire");

    let guarded = r#"
        import { getServerSession } from "next-auth";
        declare const db: any;
        export async function GET(req: any) {
            const session = await getServerSession();
            if (!session) return new Response("Unauthorized", { status: 401 });
            const users = await db.findAll();
            return Response.json(users);
        }
    "#;
    let res = scan_files(&[("app/api/users/route.ts", guarded, "ts")]);
    assert!(!fires(&res), "Next.js auth guard covers the query");
}

#[test]
fn probe_route_auth_11_health_and_login_routes_are_exempt() {
    let health = r#"
        declare const app: any;
        app.get("/health", (req: any, res: any) => {
            res.send("ok");
        });
    "#;
    assert!(
        !fires(&scan_ts(health)),
        "trivial health route stays silent"
    );

    let login = r#"
        declare const app: any;
        declare const db: any;
        app.post("/login", async (req: any, res: any) => {
            const user = await db.findOne({ email: req.body.email });
            res.json(user);
        });
    "#;
    assert!(
        !fires(&scan_ts(login)),
        "credential route is intentionally public"
    );
}

#[test]
fn probe_route_auth_12_middleware_identifier_gets_no_route_metadata() {
    let src = r#"
        declare const app: any;
        declare const db: any;
        function requireAuth(req: any, res: any, next: any) {
            db.logAttempt(req);
            return next();
        }
        app.post("/users", requireAuth, async (req: any, res: any) => {
            if (!req.user) return res.sendStatus(401);
            const user = await db.create(req.body);
            res.json(user);
        });
    "#;
    let res = scan_ts(src);
    assert!(
        res.checker.is_empty(),
        "middleware must not inherit the route metadata: {:?}",
        res.checker
    );
}
