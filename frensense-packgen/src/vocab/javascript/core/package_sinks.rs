// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

/// Package-scoped framework sinks: named AFTER import-origin resolution,
/// not by bare call name. A row fires only when the caller's origin
/// resolves to the declaring package (`@prisma/client` files arm via
/// `import { PrismaClient }`, the singleton factory `new PrismaClient()`,
/// or a receiver imported under the package); everywhere else the call
/// name stays inert — an unrelated object with a same-named method never
/// inherits the framework's sink semantics. `(dotted call, package, label)`.
pub(crate) static JS_PACKAGE_SCOPED_SINKS: &[(&str, &str, crate::role_map::SinkLabel, &[usize])] =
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
