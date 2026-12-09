// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

/// Per-slot danger facts for sinks whose argument positions carry different
/// semantics. `(call, dangerous_slots, binding_args_safe)`.
///
/// Without these, `jwt.verify(token, secret)` alerts on slot 1 (the
/// developer-controlled secret) and `query(sql, params)` alerts on the
/// *parameterized* values, the two largest structural FP classes.
/// Empty `dangerous_slots` = every slot dangerous (the default when a call
/// has no entry here).
use crate::vocab::SinkSignatureTable;

pub(crate) static JS_SINK_SIGNATURES: SinkSignatureTable = &[
    // Prototype pollution: slot 1 is the prototype, the only attacker channel
    // (`setPrototypeOf(object, proto)`); slot 0 is the object re-parented.
    ("setPrototypeOf", &[1], false),
    // ── Crypto / auth: slot 1 is a developer-controlled key/secret ──
    // NOTE: jwt.verify/jwt.decode are deliberately NOT here and NOT in the
    // sink table: verification APIs consume tainted tokens *by design*,
    // they validate, they don't execute. Treating them as sinks made every
    // auth middleware a false positive.
    ("decrypt", &[0], false), // crypto.decrypt(ciphertext, key)
    ("privateDecrypt", &[0], false),
    ("createDecipheriv", &[0, 1], false),
    // ── Parameterized SQL: slot 1+ is the binding channel (safe) ──
    ("prepare", &[0], true), // db.prepare(sql) - slot 0 is SQL string, receiver is DB handle
    ("query", &[0], true),   // pool.query(sql, params)
    ("execute", &[0], true), // mysql2 / prepare(sql, params)
    ("raw", &[0], true),     // sequelize
    // NOTE: pg-promise `any` and sqlite `all` deliberately absent: as bare
    // names they match `Promise.any(...)`/`Promise.all(...)` - ubiquitous,
    // benign JS - with no receiver guard for non-HTTP verbs (juice-shop
    // restoreOverwrittenFilesWithOriginals.ts:26). Restore them with the
    // spec's ambiguous-verb + receiver-root vocabulary (sqlite/pg-promise
    // roots), not as blanket sinks.
    ("one", &[0], true),
    ("none", &[0], true),
    ("get", &[0], true), // sqlite .get(sql, params)
    ("run", &[0], true), // sqlite .run(sql, params)
    // ── Open Redirect: slot 0 is the target URL (receiver is context/response) ──
    ("redirect", &[0], false),
    // ── Template rendering: slot 0 is the view name (template-executed),
    // slot 1 the locals data object (data only, not SSTI) ──
    ("res.render", &[0], false),
    ("ejs.render", &[0], false),
    ("pug.render", &[0], false),
    ("handlebars.render", &[0], false),
    ("nunjucks.render", &[0], false),
    // ── Path traversal: slot 0 is the destination path, slot 1 the file
    // content buffer (tainted upload bytes written to a fixed path are not
    // traversal) ──
    ("writeFile", &[0], false),
    // ── Storage / KV / Cache: receiver is the storage handle ──
    ("put", &[0, 1], false),
    ("delete", &[0], false),
    ("del", &[0], false),
    ("set", &[0, 1], false),
    ("append", &[0, 1], false),
    // ── HTTP client sinks: slot 0 is the destination URL/target ──
    // Data, options and config slots (body/headers/method) carry user
    // content by design and are not an injection channel for an SSRF-class
    // sink, and a tainted RECEIVER under a slot-restricted sink is the
    // client handle, not data (engine: receiver-taint rule). The earlier
    // "SSRF via options.host" concern stays covered by the qualified
    // dotted entries (undici.fetch, axios.request, ...), whose full-name
    // keys keep all-args signatures. Measured on 11 local repos: 192 of
    // 263 HTTP-callee findings taint arg1/arg2 or the receiver of a
    // constant-URL call; the destination-URL findings (slot 0) still fire.
    // jwt.sign(payload, secret, opts): the payload is data by design; a
    // tainted SECRET (slot 1) is the injectable position.
    ("jwt.sign", &[1], false),
    ("fetch", &[0], false),   // fetch(url, init) - init = method/headers/body
    ("post", &[0], false),    // client.post(url, data, config)
    ("patch", &[0], false),   // client.patch(url, data, config)
    ("request", &[0], false), // client.request(url, options)
    ("send", &[0], false),    // client.send(dest, payload) - dest/target slot 0
    ("createHmac", &[1], false), // createHmac(algo, key)
    ("createCipheriv", &[2], false), // createCipheriv(algo, key, iv)
    ("scrypt", &[0], false),  // scrypt(password, salt), slot 0 is the credential
    ("pbkdf2", &[0], false),
    // ── IDOR-class finders: identity-payload only (see JS_IDOR_SINKS) ──
    // (`findOne({ _id: taint })` answers "which record" - an access-control
    // concern, not an injection; the driver parameterizes values). Their
    // dangerous slot is declared on the package-scoped row in
    // `JS_PACKAGE_SCOPED_SINKS`, which also carries the role/label the scoped
    // fact installs with; identity payloads are reported (Idor class) and
    // everything else is suppressed by the engine's identity-payload gate.
];
