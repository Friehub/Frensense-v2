// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

pub(crate) static JS_SINK_NAMES: &[(&str, crate::role_map::SinkLabel)] = &[
    // Modern attack patterns
    ("insertAdjacentHTML", crate::role_map::SinkLabel::XssDom),
    ("insertAdjacentElement", crate::role_map::SinkLabel::XssDom),
    (
        "createContextualFragment",
        crate::role_map::SinkLabel::XssDom,
    ),
    ("write", crate::role_map::SinkLabel::XssDom),
    ("writeln", crate::role_map::SinkLabel::XssDom),
    ("srcdoc", crate::role_map::SinkLabel::XssDom),
    // URL-bearing attributes. A JSX attribute lowers to a property store on
    // the props object, and `href`/`src` take a URL the browser resolves as
    // code when it carries a `javascript:` scheme, so a tainted
    // `<a href={u}>` / `<iframe src={u}>` (or `el.href = u`) is reflected
    // XSS. They are declared bare because an attribute write has no receiver
    // root to qualify: the field name alone is the sink, exactly as `srcdoc`
    // above. Declared here, ahead of the dotted `location.href` entry, so the
    // bare name's role wins (`location.href` keeps OpenRedirect on its key).
    ("href", crate::role_map::SinkLabel::XssReflected),
    ("src", crate::role_map::SinkLabel::XssReflected),
    ("setAttribute", crate::role_map::SinkLabel::XssDom),
    ("setAttributeNS", crate::role_map::SinkLabel::XssDom),
    ("setHeader", crate::role_map::SinkLabel::HeaderInjection),
    ("header", crate::role_map::SinkLabel::HeaderInjection),
    ("append", crate::role_map::SinkLabel::HeaderInjection),
    ("cookie", crate::role_map::SinkLabel::CookiePoisoning),
    ("type", crate::role_map::SinkLabel::ContentTypeInjection),
    ("appendFile", crate::role_map::SinkLabel::PathTraversal),
    ("appendFileSync", crate::role_map::SinkLabel::PathTraversal),
    ("copyFile", crate::role_map::SinkLabel::PathTraversal),
    ("copyFileSync", crate::role_map::SinkLabel::PathTraversal),
    ("mkdir", crate::role_map::SinkLabel::PathTraversal),
    ("mkdirSync", crate::role_map::SinkLabel::PathTraversal),
    ("rename", crate::role_map::SinkLabel::PathTraversal),
    ("renameSync", crate::role_map::SinkLabel::PathTraversal),
    ("rmdir", crate::role_map::SinkLabel::PathTraversal),
    ("rmdirSync", crate::role_map::SinkLabel::PathTraversal),
    ("lstat", crate::role_map::SinkLabel::PathTraversal),
    ("lstatSync", crate::role_map::SinkLabel::PathTraversal),
    ("chmod", crate::role_map::SinkLabel::PathTraversal),
    ("chown", crate::role_map::SinkLabel::PathTraversal),
    ("symlink", crate::role_map::SinkLabel::PathTraversal),
    ("realpath", crate::role_map::SinkLabel::PathTraversal),
    ("realpathSync", crate::role_map::SinkLabel::PathTraversal),
    (
        "createWriteStream",
        crate::role_map::SinkLabel::PathTraversal,
    ),
    ("openSync", crate::role_map::SinkLabel::PathTraversal),
    ("fopen", crate::role_map::SinkLabel::PathTraversal),
    ("readdir", crate::role_map::SinkLabel::PathTraversal),
    ("readdirSync", crate::role_map::SinkLabel::PathTraversal),
    ("axios.get", crate::role_map::SinkLabel::Ssrf),
    ("axios.post", crate::role_map::SinkLabel::Ssrf),
    ("axios.put", crate::role_map::SinkLabel::Ssrf),
    ("axios.delete", crate::role_map::SinkLabel::Ssrf),
    ("axios.patch", crate::role_map::SinkLabel::Ssrf),
    ("axios.request", crate::role_map::SinkLabel::Ssrf),
    ("axios.head", crate::role_map::SinkLabel::Ssrf),
    ("axios.options", crate::role_map::SinkLabel::Ssrf),
    ("got.get", crate::role_map::SinkLabel::Ssrf),
    ("got.post", crate::role_map::SinkLabel::Ssrf),
    ("got.put", crate::role_map::SinkLabel::Ssrf),
    ("got.stream", crate::role_map::SinkLabel::Ssrf),
    ("superagent.get", crate::role_map::SinkLabel::Ssrf),
    ("superagent.post", crate::role_map::SinkLabel::Ssrf),
    ("ky.get", crate::role_map::SinkLabel::Ssrf),
    ("ky.post", crate::role_map::SinkLabel::Ssrf),
    ("http.request", crate::role_map::SinkLabel::Ssrf),
    ("https.request", crate::role_map::SinkLabel::Ssrf),
    ("undici.fetch", crate::role_map::SinkLabel::Ssrf),
    ("undici.request", crate::role_map::SinkLabel::Ssrf),
    ("needle.get", crate::role_map::SinkLabel::Ssrf),
    ("needle.post", crate::role_map::SinkLabel::Ssrf),
    ("execaCommand", crate::role_map::SinkLabel::CommandInjection),
    (
        "execaCommandSync",
        crate::role_map::SinkLabel::CommandInjection,
    ),
    ("$", crate::role_map::SinkLabel::CommandInjection),
    ("shell.exec", crate::role_map::SinkLabel::CommandInjection),
    ("shell.run", crate::role_map::SinkLabel::CommandInjection),
    ("cp.exec", crate::role_map::SinkLabel::CommandInjection),
    ("aggregate", crate::role_map::SinkLabel::NoSqlInjection),
    ("distinct", crate::role_map::SinkLabel::NoSqlInjection),
    ("countDocuments", crate::role_map::SinkLabel::NoSqlInjection),
    (
        "estimatedDocumentCount",
        crate::role_map::SinkLabel::NoSqlInjection,
    ),
    ("replaceOne", crate::role_map::SinkLabel::NoSqlInjection),
    ("bulkWrite", crate::role_map::SinkLabel::NoSqlInjection),
    ("remove", crate::role_map::SinkLabel::NoSqlInjection), // mongoose Model.remove
    ("hget", crate::role_map::SinkLabel::NoSqlInjection),
    ("hset", crate::role_map::SinkLabel::NoSqlInjection),
    ("del", crate::role_map::SinkLabel::NoSqlInjection),
    ("deepMerge", crate::role_map::SinkLabel::PrototypePollution),
    ("merge", crate::role_map::SinkLabel::PrototypePollution),
    ("defaults", crate::role_map::SinkLabel::PrototypePollution),
    ("extend", crate::role_map::SinkLabel::PrototypePollution),
    ("deepExtend", crate::role_map::SinkLabel::PrototypePollution),
    ("mixin", crate::role_map::SinkLabel::PrototypePollution),
    ("cloneDeep", crate::role_map::SinkLabel::PrototypePollution),
    ("decode", crate::role_map::SinkLabel::JwtUnsafeDecode),
    ("existsSync", crate::role_map::SinkLabel::Toctou),
    ("exists", crate::role_map::SinkLabel::Toctou),
    ("gql", crate::role_map::SinkLabel::GraphqlInjection),
    ("buildSchema", crate::role_map::SinkLabel::GraphqlInjection),
    ("graphql", crate::role_map::SinkLabel::GraphqlInjection),
    (
        "makeExecutableSchema",
        crate::role_map::SinkLabel::GraphqlInjection,
    ),
    ("cp.spawn", crate::role_map::SinkLabel::CommandInjection),
    ("cp.execFile", crate::role_map::SinkLabel::CommandInjection),
    ("proc.exec", crate::role_map::SinkLabel::CommandInjection),
    (
        "childProcess.exec",
        crate::role_map::SinkLabel::CommandInjection,
    ),
    // Code Execution
    // First-party recipe interpreter: RecipeExecutor.execute runs the
    // recipe's logic expressions through the execution engine's mathjs
    // evaluator (see @friehub/execution-engine dist/utils/logicEngine.js:
    // evaluate -> math.evaluate(expression, scope)). Request bodies that
    // become expression/recipe config must not reach it. Dotted entry so
    // the (receiver, method) pair - not the bare verb `execute` - governs
    // matching: generic `.execute()` receivers stay silent.
    (
        "RecipeExecutor.execute",
        crate::role_map::SinkLabel::CodeExecution,
    ),
    ("eval", crate::role_map::SinkLabel::CodeExecution),
    ("Function", crate::role_map::SinkLabel::CodeExecution),
    ("RegExp", crate::role_map::SinkLabel::Regex),
    ("RegExp.compile", crate::role_map::SinkLabel::Regex),
    ("runInNewContext", crate::role_map::SinkLabel::CodeExecution),
    (
        "runInThisContext",
        crate::role_map::SinkLabel::CodeExecution,
    ),
    ("require", crate::role_map::SinkLabel::CodeExecution),
    ("import", crate::role_map::SinkLabel::CodeExecution),
    // Command Injection
    ("exec", crate::role_map::SinkLabel::CommandInjection),
    ("execSync", crate::role_map::SinkLabel::CommandInjection),
    ("spawn", crate::role_map::SinkLabel::CommandInjection),
    ("spawnSync", crate::role_map::SinkLabel::CommandInjection),
    ("execFile", crate::role_map::SinkLabel::CommandInjection),
    ("execFileSync", crate::role_map::SinkLabel::CommandInjection),
    ("shelljs.exec", crate::role_map::SinkLabel::CommandInjection),
    ("execa", crate::role_map::SinkLabel::CommandInjection),
    // SQL Injection
    ("query", crate::role_map::SinkLabel::SqlInjection),
    ("execute", crate::role_map::SinkLabel::SqlInjection),
    ("executeRaw", crate::role_map::SinkLabel::SqlInjection),
    ("queryRaw", crate::role_map::SinkLabel::SqlInjection),
    ("raw", crate::role_map::SinkLabel::SqlInjection),
    ("prepare", crate::role_map::SinkLabel::SqlInjection),
    ("run", crate::role_map::SinkLabel::SqlInjection), // sqlite3/knex .run()
    ("one", crate::role_map::SinkLabel::SqlInjection), // pg-promise
    ("none", crate::role_map::SinkLabel::SqlInjection),
    // Path Traversal
    ("readFile", crate::role_map::SinkLabel::PathTraversal),
    ("readFileSync", crate::role_map::SinkLabel::PathTraversal),
    (
        "createReadStream",
        crate::role_map::SinkLabel::PathTraversal,
    ),
    ("writeFile", crate::role_map::SinkLabel::PathTraversal),
    ("unlink", crate::role_map::SinkLabel::PathTraversal),
    ("stat", crate::role_map::SinkLabel::PathTraversal),
    ("access", crate::role_map::SinkLabel::PathTraversal),
    // SSRF
    ("fetch", crate::role_map::SinkLabel::Ssrf),
    ("axios.get", crate::role_map::SinkLabel::Ssrf),
    ("axios.post", crate::role_map::SinkLabel::Ssrf),
    ("http.get", crate::role_map::SinkLabel::Ssrf),
    ("https.get", crate::role_map::SinkLabel::Ssrf),
    ("got", crate::role_map::SinkLabel::Ssrf),
    ("node-fetch", crate::role_map::SinkLabel::Ssrf),
    // Open Redirect
    ("redirect", crate::role_map::SinkLabel::OpenRedirect),
    ("location.href", crate::role_map::SinkLabel::OpenRedirect),
    ("window.location", crate::role_map::SinkLabel::OpenRedirect),
    // XSS
    ("innerHTML", crate::role_map::SinkLabel::XssDom),
    ("outerHTML", crate::role_map::SinkLabel::XssDom),
    ("document.write", crate::role_map::SinkLabel::XssDom),
    ("document.writeln", crate::role_map::SinkLabel::XssDom),
    (
        "dangerouslySetInnerHTML",
        crate::role_map::SinkLabel::XssDom,
    ),
    ("vhtml", crate::role_map::SinkLabel::XssDom), // SFC template writes
    // Storage Write
    ("setItem", crate::role_map::SinkLabel::StorageWrite),
    // Log Leak
    // SSTI - Template engine renders
    ("ejs.render", crate::role_map::SinkLabel::TemplateSsti),
    ("ejs.renderFile", crate::role_map::SinkLabel::TemplateSsti),
    ("pug.compile", crate::role_map::SinkLabel::TemplateSsti),
    ("pug.render", crate::role_map::SinkLabel::TemplateSsti),
    (
        "handlebars.compile",
        crate::role_map::SinkLabel::TemplateSsti,
    ),
    (
        "handlebars.render",
        crate::role_map::SinkLabel::TemplateSsti,
    ),
    ("nunjucks.render", crate::role_map::SinkLabel::TemplateSsti),
    (
        "nunjucks.renderString",
        crate::role_map::SinkLabel::TemplateSsti,
    ),
    (
        "nunjucks.renderFile",
        crate::role_map::SinkLabel::TemplateSsti,
    ),
    ("marko.render", crate::role_map::SinkLabel::TemplateSsti),
    ("eta.render", crate::role_map::SinkLabel::TemplateSsti),
    ("swig.render", crate::role_map::SinkLabel::TemplateSsti),
    ("liquid.render", crate::role_map::SinkLabel::TemplateSsti),
    ("mustache.render", crate::role_map::SinkLabel::TemplateSsti),
    ("jade.render", crate::role_map::SinkLabel::TemplateSsti),
    (
        "react-dom/server.renderToString",
        crate::role_map::SinkLabel::TemplateSsti,
    ),
    (
        "vue-server-renderer.renderToString",
        crate::role_map::SinkLabel::TemplateSsti,
    ),
    // Insecure Deserialization
    // `serialize` / `deserialize` are ordinary method names (every RPC
    // transformer has them); node-serialize's RCE entry point is
    // `unserialize`.
    ("unserialize", crate::role_map::SinkLabel::UnsafeDeserialize),
    (
        "node-serialize.unserialize",
        crate::role_map::SinkLabel::UnsafeDeserialize,
    ),
    // Qualified forms of receiver-gated verbs (see BOOTSTRAP_AMBIGUOUS_VERBS).
    ("res.write", crate::role_map::SinkLabel::XssDom),
    ("response.write", crate::role_map::SinkLabel::XssDom),
    ("document.write", crate::role_map::SinkLabel::XssDom),
    ("reply.send", crate::role_map::SinkLabel::XssReflected),
    ("response.send", crate::role_map::SinkLabel::XssReflected),
    ("_.merge", crate::role_map::SinkLabel::PrototypePollution),
    (
        "lodash.merge",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    (
        "_.defaultsDeep",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    ("_.extend", crate::role_map::SinkLabel::PrototypePollution),
    ("$.extend", crate::role_map::SinkLabel::PrototypePollution),
    (
        "jQuery.extend",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    ("yaml.load", crate::role_map::SinkLabel::UnsafeDeserialize),
    (
        "js-yaml.load",
        crate::role_map::SinkLabel::UnsafeDeserialize,
    ),
    (
        "msgpack.decode",
        crate::role_map::SinkLabel::UnsafeDeserialize,
    ),
    (
        "msgpack.unpack",
        crate::role_map::SinkLabel::UnsafeDeserialize,
    ),
    // Prototype Pollution
    (
        "Object.assign",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    ("_.merge", crate::role_map::SinkLabel::PrototypePollution),
    (
        "lodash.merge",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    (
        "_.defaultsDeep",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    ("_.set", crate::role_map::SinkLabel::PrototypePollution),
    ("_.unset", crate::role_map::SinkLabel::PrototypePollution),
    (
        "lodash.unset",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    ("unset", crate::role_map::SinkLabel::PrototypePollution),
    ("_.omit", crate::role_map::SinkLabel::PrototypePollution),
    (
        "lodash.omit",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    ("omit", crate::role_map::SinkLabel::PrototypePollution),
    ("$.extend", crate::role_map::SinkLabel::PrototypePollution),
    (
        "jQuery.extend",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    (
        "angular.merge",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    (
        "setPrototypeOf",
        crate::role_map::SinkLabel::PrototypePollution,
    ),
    // XXE
    ("DOMParser", crate::role_map::SinkLabel::Xxe),
    // JWT: jwt.sign kept (tainted payload signed into a token is worth
    // flagging); verify/decode removed, they are validators, not sinks.
    ("jwt.sign", crate::role_map::SinkLabel::Jwt),
    // Cloudflare Workers / Prisma
    ("c.redirect", crate::role_map::SinkLabel::OpenRedirect),
    ("env.KV.put", crate::role_map::SinkLabel::StorageWrite),
    ("KVNamespace.put", crate::role_map::SinkLabel::StorageWrite),
    (
        "KVNamespace.delete",
        crate::role_map::SinkLabel::StorageWrite,
    ),
    ("env.DB.prepare", crate::role_map::SinkLabel::SqlInjection),
    ("res.send", crate::role_map::SinkLabel::XssReflected),
    ("res.json", crate::role_map::SinkLabel::ResponseLeak),
    ("res.redirect", crate::role_map::SinkLabel::OpenRedirect),
    ("res.render", crate::role_map::SinkLabel::TemplateSsti),
    ("revalidatePath", crate::role_map::SinkLabel::StorageWrite),
    ("R2Bucket.put", crate::role_map::SinkLabel::StorageWrite),
    (
        "D1Database.prepare",
        crate::role_map::SinkLabel::SqlInjection,
    ),
    ("DurableObjectStub.fetch", crate::role_map::SinkLabel::Ssrf),
    ("Queue.send", crate::role_map::SinkLabel::Ssrf),
    // ── Verb-gating client roots (ambiguous-verb vocabulary) ──
    // Dotted entries arm receiver gating for their last segment when that
    // segment is in BOOTSTRAP_AMBIGUOUS_VERBS (currently only aggregate;
    // exec/query/del entries kept ungated per the probe suite + benchmark
    // vuln-case evidence - they still add exact-key sinks for
    // qualified/static forms).
    // Roots come from the true-positive shapes: corpus SQLi positives
    // (db/pool/sequelize/AppDataSource/dataSource), juice-shop TPs
    // (models.sequelize), sqlite (db.exec). Non-client receivers (pipeline,
    // re, redis, trpc, prisma, env, service helpers) fall outside the armed
    // roots and stop firing for the armed verbs.
    (
        "child_process.exec",
        crate::role_map::SinkLabel::CommandInjection,
    ),
    ("db.query", crate::role_map::SinkLabel::SqlInjection),
    ("db.prepare", crate::role_map::SinkLabel::SqlInjection),
    ("db.exec", crate::role_map::SinkLabel::CommandInjection),
    ("pool.query", crate::role_map::SinkLabel::SqlInjection),
    ("connection.query", crate::role_map::SinkLabel::SqlInjection),
    ("conn.query", crate::role_map::SinkLabel::SqlInjection),
    ("tx.query", crate::role_map::SinkLabel::SqlInjection),
    ("sequelize.query", crate::role_map::SinkLabel::SqlInjection),
    (
        "models.sequelize.query",
        crate::role_map::SinkLabel::SqlInjection,
    ),
    (
        "AppDataSource.query",
        crate::role_map::SinkLabel::SqlInjection,
    ),
    ("dataSource.query", crate::role_map::SinkLabel::SqlInjection),
    ("pg.query", crate::role_map::SinkLabel::SqlInjection),
    ("mysql.query", crate::role_map::SinkLabel::SqlInjection),
    ("mysql2.query", crate::role_map::SinkLabel::SqlInjection),
    ("sqlite.query", crate::role_map::SinkLabel::SqlInjection),
    ("sqlite3.query", crate::role_map::SinkLabel::SqlInjection),
    (
        "better-sqlite3.query",
        crate::role_map::SinkLabel::SqlInjection,
    ),
    ("client.query", crate::role_map::SinkLabel::SqlInjection),
    ("knex.query", crate::role_map::SinkLabel::SqlInjection),
    ("sqlite.exec", crate::role_map::SinkLabel::SqlInjection),
    ("sqlite3.exec", crate::role_map::SinkLabel::SqlInjection),
    ("client.exec", crate::role_map::SinkLabel::CommandInjection),
    (
        "Model.aggregate",
        crate::role_map::SinkLabel::NoSqlInjection,
    ),
];
