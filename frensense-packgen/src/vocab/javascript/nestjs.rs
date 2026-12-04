// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! NestJS provider vocabulary: package-scoped database and ORM sinks.
//!
//! Covers:
//! - `@nestjs/typeorm`: raw query execution on `EntityManager` / `Repository`
//! - `@nestjs/mongoose`: model query finders and updaters
//!
//! NOTE: `@nestjs/config` `ConfigService.get` is intentionally EXCLUDED from
//! sources because it returns developer-controlled application configuration.
use crate::vocab::PackageSinkTable;

use crate::role_map::SinkLabel;

/// Package-scoped sinks for NestJS integrations (`call`, `package`, `label`).
pub(super) static NESTJS_PACKAGE_SCOPED_SINKS: PackageSinkTable = &[
    ("query", "@nestjs/typeorm", SinkLabel::SqlInjection, &[0]),
    (
        "createQueryBuilder",
        "@nestjs/typeorm",
        SinkLabel::SqlInjection,
        &[0],
    ),
    ("execute", "@nestjs/typeorm", SinkLabel::SqlInjection, &[0]),
    ("find", "@nestjs/mongoose", SinkLabel::NoSqlInjection, &[0]),
    (
        "findOne",
        "@nestjs/mongoose",
        SinkLabel::NoSqlInjection,
        &[0],
    ),
    (
        "findById",
        "@nestjs/mongoose",
        SinkLabel::NoSqlInjection,
        &[0],
    ),
    (
        "updateOne",
        "@nestjs/mongoose",
        SinkLabel::NoSqlInjection,
        &[0],
    ),
    (
        "updateMany",
        "@nestjs/mongoose",
        SinkLabel::NoSqlInjection,
        &[0],
    ),
    (
        "deleteOne",
        "@nestjs/mongoose",
        SinkLabel::NoSqlInjection,
        &[0],
    ),
    (
        "deleteMany",
        "@nestjs/mongoose",
        SinkLabel::NoSqlInjection,
        &[0],
    ),
];

/// Route registration patterns for NestJS controller decorators.
pub(super) static NESTJS_ROUTE_PATTERNS: &[&str] =
    &["@Get(", "@Post(", "@Put(", "@Delete(", "@Patch(", "@All("];
