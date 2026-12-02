// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Static sink/source tables shared by the JS and TS specs.

// ── Static sink/source tables ─────────────────────────────────────────────────

pub(super) static JS_SINK_NAMES: &[(&str, crate::role_map::SinkLabel)] = &[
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

/// Package-scoped framework sinks: named AFTER import-origin resolution,
/// not by bare call name. A row fires only when the caller's origin
/// resolves to the declaring package (`@prisma/client` files arm via
/// `import { PrismaClient }`, the singleton factory `new PrismaClient()`,
/// or a receiver imported under the package); everywhere else the call
/// name stays inert — an unrelated object with a same-named method never
/// inherits the framework's sink semantics. `(dotted call, package, label)`.
pub(super) static JS_PACKAGE_SCOPED_SINKS: &[(&str, &str, crate::role_map::SinkLabel, &[usize])] =
    &[
        // MongoDB/ORM finder and updater verbs (#242): `find`, `findOne`,
        // `deleteMany`, `updateOne` ... are everyday array/Map/helper names, so
        // a bare declaration flagged unrelated receivers (`items.find`,
        // `_.find`). Each row is the driver that defines the query semantics;
        // `mongoose`/`mongodb` are also reachable from `@nestjs/mongoose` through
        // the sibling-package generalisation. The identity keys that make these
        // IDOR finders (`JS_IDOR_SINKS`) are name-keyed and ride along.
        (
            "find",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findOne",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findById",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findByIdAndUpdate",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findByIdAndDelete",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "updateOne",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "updateMany",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "deleteOne",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "deleteMany",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "insertOne",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "insertMany",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findOneAndUpdate",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findOneAndDelete",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findOneAndReplace",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        // `count`/`update` are the generic names of the converted set: every
        // collection, Map and queue helper carries them. Scoped like the rest
        // of the family instead of matching any receiver.
        (
            "count",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "update",
            "mongoose",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "find",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findOne",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "updateOne",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "updateMany",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "deleteOne",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "deleteMany",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "insertOne",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "insertMany",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findOneAndUpdate",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findOneAndDelete",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "findOneAndReplace",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "count",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        (
            "update",
            "mongodb",
            crate::role_map::SinkLabel::NoSqlInjection,
            &[0],
        ),
        // sequelize's Model API: `findAll`/`destroy` are its query entry points.
        (
            "findAll",
            "sequelize",
            crate::role_map::SinkLabel::SqlInjection,
            &[0],
        ),
        (
            "destroy",
            "sequelize",
            crate::role_map::SinkLabel::SqlInjection,
            &[0],
        ),
        (
            "prisma.$queryRawUnsafe",
            "@prisma/client",
            crate::role_map::SinkLabel::SqlInjection,
            &[0],
        ),
        (
            "prisma.$executeRawUnsafe",
            "@prisma/client",
            crate::role_map::SinkLabel::SqlInjection,
            &[0],
        ),
    ];

/// Per-slot danger facts for sinks whose argument positions carry different
/// semantics. `(call, dangerous_slots, binding_args_safe)`.
///
/// Without these, `jwt.verify(token, secret)` alerts on slot 1 (the
/// developer-controlled secret) and `query(sql, params)` alerts on the
/// *parameterized* values, the two largest structural FP classes.
/// Empty `dangerous_slots` = every slot dangerous (the default when a call
/// has no entry here).
pub(super) static JS_SINK_SIGNATURES: &[(&str, &[usize], bool)] = &[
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

/// Top-level object keys that mark a query payload as an *identity*
/// payload (which record, an access-control question). Deliberately does
/// NOT include clause wrappers (`where`, `$where`, `filter`, ...): the
/// driver parameterizes clause leaf values, so a where-wrapped taint is
/// structurally unprovable as a violation and must not report (zero-FP).
pub(super) const JS_IDOR_IDENTITY_KEYS: &[&str] = &["_id", "id", "owner", "userId", "user"];

/// IDOR-class finder/updater sinks: these only report when the tainted
/// argument IS an identity payload (see `LanguageSpec::known_idor_sinks`).
pub(super) static JS_IDOR_SINKS: &[(&str, &[&str])] = &[
    ("findOne", JS_IDOR_IDENTITY_KEYS),
    ("findOneAndUpdate", JS_IDOR_IDENTITY_KEYS),
    ("findOneAndDelete", JS_IDOR_IDENTITY_KEYS),
    ("findOneAndReplace", JS_IDOR_IDENTITY_KEYS),
    ("findByIdAndUpdate", JS_IDOR_IDENTITY_KEYS),
    ("findByIdAndDelete", JS_IDOR_IDENTITY_KEYS),
    ("find", JS_IDOR_IDENTITY_KEYS),
    ("findAll", JS_IDOR_IDENTITY_KEYS),
    ("update", JS_IDOR_IDENTITY_KEYS),
    ("updateOne", JS_IDOR_IDENTITY_KEYS),
    ("updateMany", JS_IDOR_IDENTITY_KEYS),
    ("deleteOne", JS_IDOR_IDENTITY_KEYS),
    ("deleteMany", JS_IDOR_IDENTITY_KEYS),
    ("destroy", JS_IDOR_IDENTITY_KEYS),
    ("count", JS_IDOR_IDENTITY_KEYS),
];

pub(super) static JS_SOURCE_PATTERNS: &[&str] = &[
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

/// Trusted session-store roots for JS/TS web apps: values derived from a
/// session accessor's return (`security.authenticatedUsers.get(token)`) are
/// server-issued, not attacker-controlled. Declared here as language/framework
/// vocabulary so no seed sidecar is needed.
pub(super) static JS_SESSION_ROOTS: &[&str] = &["authenticatedUsers"];
