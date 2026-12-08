// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! C provider vocabulary, translated verbatim from
//! `frensense-lang`'s `providers/c_lang.rs` (Phase 6.3c; lang's copy deleted in
//! 6.3d - this static data is the sole source).

use super::LanguageVocab;
use super::call_last_segment;
use crate::role_map::{PropagatorRule, SanitizerKind};
use crate::vocab::SinkSignatureTable;

pub(super) static C_SINK_NAMES: &[(&str, crate::role_map::SinkLabel)] = &[
    // Code Execution
    ("system", crate::role_map::SinkLabel::CommandInjection),
    ("popen", crate::role_map::SinkLabel::CommandInjection),
    ("exec", crate::role_map::SinkLabel::CommandInjection),
    ("execve", crate::role_map::SinkLabel::CommandInjection),
    ("execl", crate::role_map::SinkLabel::CommandInjection),
    ("execlp", crate::role_map::SinkLabel::CommandInjection),
    ("execvp", crate::role_map::SinkLabel::CommandInjection),
    ("execvpe", crate::role_map::SinkLabel::CommandInjection),
    // SQL Injection
    ("mysql_query", crate::role_map::SinkLabel::SqlInjection),
    ("sqlite3_exec", crate::role_map::SinkLabel::SqlInjection),
    // Path Traversal
    ("fopen", crate::role_map::SinkLabel::PathTraversal),
    ("open", crate::role_map::SinkLabel::PathTraversal),
    ("unlink", crate::role_map::SinkLabel::PathTraversal),
    ("stat", crate::role_map::SinkLabel::PathTraversal),
    ("access", crate::role_map::SinkLabel::PathTraversal),
    // Buffer Overflow / Memory Safety
    //
    // Unsized copies only: a tainted source into gets/strcpy/strcat is an
    // unbounded write. Sized copies (memcpy, memmove, memset, strncpy,
    // strncat) are deliberately NOT taint sinks - they carry an explicit
    // length, so boundedness is a spatial question for the capacity-based
    // checker, and every idiomatic `memcpy(buf, getenv_derived, n)` pattern
    // (config parsing, path building) alerted on normal input handling.
    ("gets", crate::role_map::SinkLabel::BufferOverflow),
    ("strcpy", crate::role_map::SinkLabel::BufferOverflow),
    ("strcat", crate::role_map::SinkLabel::BufferOverflow),
    ("sprintf", crate::role_map::SinkLabel::FormatString),
    ("vsprintf", crate::role_map::SinkLabel::FormatString),
    ("printf", crate::role_map::SinkLabel::FormatString),
    ("snprintf", crate::role_map::SinkLabel::FormatString),
    ("sscanf", crate::role_map::SinkLabel::FormatString),
    ("mktemp", crate::role_map::SinkLabel::PathTraversal),
    ("tmpnam", crate::role_map::SinkLabel::PathTraversal),
];

pub(super) static C_SINK_SIGNATURES: SinkSignatureTable = &[
    // (call, dangerous slots, binding slots safe)
    // sprintf/vsprintf(dst, fmt, ...), printf(fmt, ...),
    // snprintf(dst, n, fmt, ...), sscanf(input, fmt, ...).
    ("sprintf", &[1], false),
    ("vsprintf", &[1], false),
    ("printf", &[0], false),
    ("snprintf", &[2], false),
    ("sscanf", &[1], false),
    // Path-taking calls: only the path argument is dangerous. `read` and
    // `write` take a descriptor and a buffer, so they are not path sinks at
    // all (19 of 48 redis findings ended at one of them).
    ("fopen", &[0], false),
    ("open", &[0], false),
    ("unlink", &[0], false),
    ("stat", &[0], false),
    ("access", &[0], false),
];

/// Where untrusted input enters a C program. `argv` is deliberately absent: a
/// command line is the invocation, chosen by whoever runs the program, so
/// `argv` reaching `fopen` is a CLI tool working as designed (it accounted for
/// every one of zlib's nine findings - minizip, untgz, zran, testzlib, all
/// tools whose operator *is* the user). The channels a program does not
/// control stay: a pipe or stdin (`fgets`, `scanf`, `stdin`), the environment
/// (`getenv`, read by a service manager or a shell it did not write), and the
/// payload it parses. A setuid tool that treats its own arguments as hostile
/// is out of this model and belongs in a review.
pub(super) static C_SOURCE_PATTERNS: &[&str] = &["getenv", "fgets", "scanf", "stdin"];

pub(super) static C_PROPAGATORS: &[PropagatorRule] = &[
    PropagatorRule {
        call: "sprintf",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "snprintf",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "strcat",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "strcpy",
        tainted_arg: None,
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "strdup",
        tainted_arg: Some(0),
        tainted_receiver: false,
    },
];

/// Calls whose RESULT does not carry the taint of their arguments:
/// numeric conversions, lengths and fresh allocations. A length is a number
/// and a new allocation is a new object, neither is the string it was sized
/// from; with both propagating, `malloc(strlen(attacker_string))` returned
/// attacker data, every object allocated through `zmalloc`/`sdsnew`
/// looked tainted and a command-line argument reached unrelated `open` calls
/// (26 of the 48 redis path-traversal findings went through `strlen` -> `malloc`).
pub(super) static C_SANITIZER_NAMES: &[&str] = &[
    "atoi", "atol", "atof", "strtol", "strtoul", "strlen", "strnlen", "wcslen", "malloc", "calloc",
    "alloca",
];

pub(super) static C_ROUTE_PATTERNS: &[&str] = &[];

/// C declares no object-finder vocabulary, on purpose. There is no C ORM
/// whose method names could carry it: a C data-access helper is named by the
/// application (`get_client_by_id`), so a pack-level list would be guessing
/// and would claim every keyed lookup in every C project. The relational
/// authorization check is therefore silent for C unless a bundle supplies
/// finder facts for the codebase, which is the honest place for that
/// knowledge. The ownership-guard half of the check is language-agnostic and
/// starts working the moment such facts exist.

fn c_classify_sanitizer(call: &str) -> Option<SanitizerKind> {
    match call_last_segment(call) {
        "atoi" | "atol" | "atof" | "strtol" | "strtoul" | "strlen" | "strnlen" | "wcslen"
        | "malloc" | "calloc" | "alloca" => Some(SanitizerKind::Full),
        _ => None,
    }
}

pub(super) const C_VOCAB: LanguageVocab = LanguageVocab {
    language: "c",
    ambiguous_verbs: crate::data::BOOTSTRAP_AMBIGUOUS_VERBS,
    global_only_sinks: &[],
    package_scoped_sinks: &[],
    sink_names: C_SINK_NAMES,
    sink_signatures: C_SINK_SIGNATURES,
    idor_sinks: &[],
    source_patterns: C_SOURCE_PATTERNS,
    request_param_names: &[],
    benign_member_paths: &[],
    sanitizer_names: C_SANITIZER_NAMES,
    classify_sanitizer: c_classify_sanitizer,
    propagators: C_PROPAGATORS,
    session_roots: &[],
    route_patterns: C_ROUTE_PATTERNS,
    http_clients: &[],
    policies: &[],
};

pub(crate) fn vocab() -> &'static LanguageVocab {
    &C_VOCAB
}
