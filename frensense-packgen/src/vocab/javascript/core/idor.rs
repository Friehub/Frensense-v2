// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

/// Top-level object keys that mark a query payload as an *identity*
/// payload (which record, an access-control question). Deliberately does
/// NOT include clause wrappers (`where`, `$where`, `filter`, ...): the
/// driver parameterizes clause leaf values, so a where-wrapped taint is
/// structurally unprovable as a violation and must not report (zero-FP).
use crate::vocab::IdorSinkTable;

const JS_IDOR_IDENTITY_KEYS: &[&str] = &["_id", "id", "owner", "userId", "user"];

/// IDOR-class finder/updater sinks: these only report when the tainted
/// argument IS an identity payload (see `LanguageSpec::known_idor_sinks`).
pub(crate) static JS_IDOR_SINKS: IdorSinkTable = &[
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
