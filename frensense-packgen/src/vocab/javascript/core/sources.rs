// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

pub(crate) static JS_SOURCE_PATTERNS: &[&str] = &[
    "req.session",
    "req.session.userId",
    "req.session.user",
    "session.",
    "req.url",
    "req.path",
    "req.hostname",
    "req.ip",
    "req.protocol",
    "req.originalUrl",
    "req.subdomains",
    "ws.data",
    "socket.data",
    "msg.data",
    "message.data",
    "ctx.request.query",
    "ctx.request.headers",
    "ctx.request.url",
    "ctx.state",
    "c.req.header",
    "c.req.path",
    "c.req.url",
    "c.req.json",
    "c.req.text",
    "c.req.formData",
    "event.headers",
    "event.requestContext",
    "event.multiValueQueryStringParameters",
    "event.isBase64Encoded",
    "req.body",
    "req.query",
    "req.params",
    "req.headers",
    "req.cookies",
    "req.file",
    "req.files",
    "request.body",
    "request.query",
    "request.params",
    "ctx.request.body",
    "ctx.query",
    "ctx.params",
    "c.req.raw",
    "c.req.query",
    "c.req.param",
    "c.req",
    "event.body",
    "event.queryStringParameters",
    "event.pathParameters",
    // h3 / Nuxt / Nitro request accessors (the handler's `event` parameter
    // itself is no longer a blanket source).
    "getQuery",
    "getValidatedQuery",
    "readBody",
    "readValidatedBody",
    "readRawBody",
    "readFormData",
    "readMultipartFormData",
    "getCookie",
    "parseCookies",
    "getRouterParam",
    "getRouterParams",
    "getHeader",
    "getHeaders",
    "getRequestURL",
    // NOTE: `process.env` deliberately NOT a source: env vars are
    // developer-controlled config, not attacker input. Treating them as
    // sources was the largest FP class in the Juice Shop baseline.
    // `process.argv` stays: CLI arguments are genuinely user-controlled.
    "process.argv",
    // Hardened for object destructuring: const { body, query, params } = req.
    // `file`/`files` deliberately absent: as bare entries they made ANY
    // parameter, phi, or member root named `file` a taint source (plain
    // helpers like `validateFile(file)` alerted on every readFile/exec use).
    // Uploads stay covered by the dotted `req.file`/`req.files` patterns.
    "body",
    "query",
    "params",
    "headers",
    "cookies",
];
