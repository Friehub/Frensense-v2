// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use regex::Regex;
use std::collections::BTreeSet;
// ---------------------------------------------------------------------------
// Text helpers
// ---------------------------------------------------------------------------

/// Source with comments removed, so a comment-only difference is not a fix.
fn strip_comments(source: &str, ext: &str) -> String {
    let block = Regex::new(r"(?s)/\*.*?\*/").expect("static regex");
    let no_block = block.replace_all(source, " ");
    let hash = matches!(ext, "py" | "pyi" | "pyw");
    let mut out = String::new();
    for line in no_block.lines() {
        let t = line.trim_start();
        if t.starts_with("//") || (hash && t.starts_with('#')) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

pub(super) fn tokens(source: &str, ext: &str) -> Vec<String> {
    let re = Regex::new(r"[A-Za-z_][A-Za-z0-9_]*|\d+|\S").expect("static regex");
    re.find_iter(&strip_comments(source, ext))
        .map(|m| m.as_str().to_string())
        .collect()
}

pub(super) fn shingles(tokens: &[String], n: usize) -> BTreeSet<String> {
    if tokens.len() < n {
        return tokens.iter().cloned().collect();
    }
    tokens.windows(n).map(|w| w.join(" ")).collect()
}

pub(super) fn jaccard<T: Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    inter / union
}

pub(super) fn call_set(source: &str, ext: &str) -> BTreeSet<String> {
    const KEYWORDS: &[&str] = &[
        "if", "for", "while", "switch", "return", "sizeof", "catch", "function", "fn", "match",
        "def", "func", "elif", "await", "async", "typeof", "new",
    ];
    let re = Regex::new(r"([A-Za-z_][A-Za-z0-9_.]*)\s*\(").expect("static regex");
    re.captures_iter(&strip_comments(source, ext))
        .map(|c| {
            let full = &c[1];
            full.rsplit('.').next().unwrap_or(full).to_string()
        })
        .filter(|n| !KEYWORDS.contains(&n.as_str()))
        .collect()
}

/// The class ids the engine resolves for a sink (`frensense_lang::severity::
/// sink_class`). A learned sanitizer is scoped to its family's class and cuts
/// only a sink whose resolved class is in that scope, so a family whose class
/// is not in this list teaches a sanitizer that can never cut anything.
///
/// Kept beside the lint because the registry (`bug_classes.json`) is
/// corpus-owned: a corpus can define any id it likes, and nothing else checks
/// that the engine agrees with it. The `engine_class_ids_match_the_engine`
/// test pins this list to `sink_class`.
pub const ENGINE_CLASS_IDS: &[&str] = &[
    "inj.sql",
    "inj.nosql",
    "inj.command",
    "inj.code",
    "inj.ssti",
    "inj.ldap",
    "inj.xpath",
    "inj.xxe",
    "inj.header",
    "inj.log",
    "inj.graphql",
    "file.traversal",
    "file.name_control",
    "file.upload",
    "net.ssrf",
    "net.open_redirect",
    "net.tls_verify",
    "web.xss",
    "web.csrf",
    "web.cookie_flags",
    "data.deserialization",
    "data.proto_pollution",
    "data.mass_assignment",
    "data.input_validation",
    "dos.redos",
    "dos.resource_limits",
    "dos.recursion",
    "info.sensitive_log",
    "info.debug_exposure",
    "crypto.weak_hash",
    "crypto.weak_cipher",
    "crypto.weak_random",
    "authz.idor",
];

/// The engine class id closest to a corpus class id, by shared name tokens
/// (`redirect.open` -> `net.open_redirect`, `inj.cmd` -> `inj.command`).
pub(super) fn nearest_engine_class(id: &str) -> Option<&'static str> {
    fn tokens(s: &str) -> BTreeSet<String> {
        s.split(['.', '_', '-'])
            // The namespace (`inj`, `net`, ...) says nothing about which class
            // is meant: `inj.format` is not `inj.command`.
            .filter(|t| {
                !t.is_empty()
                    && !matches!(
                        *t,
                        "inj"
                            | "net"
                            | "file"
                            | "web"
                            | "data"
                            | "dos"
                            | "info"
                            | "crypto"
                            | "authz"
                            | "memory"
                    )
            })
            .map(|t| match t {
                "cmd" => "command".to_string(),
                other => other.to_ascii_lowercase(),
            })
            .collect()
    }
    let want = tokens(id);
    ENGINE_CLASS_IDS
        .iter()
        .map(|c| (*c, tokens(c).intersection(&want).count()))
        .filter(|(_, n)| *n > 0)
        .max_by_key(|(c, n)| (*n, std::cmp::Reverse(edit_distance(id, c))))
        .map(|(c, _)| c)
}

pub(super) fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (ei, ca) in a.iter().enumerate() {
        let mut cur: Vec<usize> = Vec::with_capacity(b.len() + 1);
        cur.push(ei + 1);
        for (ej, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            // Rows are walked by adjacent pairs, so every lookup is one the
            // loop itself has already filled: `unwrap_or` only states that.
            let up = prev.get(ej + 1).copied().unwrap_or(ej + 1) + 1;
            let left = cur.last().copied().unwrap_or(ei) + 1;
            let diag = prev.get(ej).copied().unwrap_or(ej) + cost;
            cur.push(up.min(left).min(diag));
        }
        prev = cur;
    }
    prev.last().copied().unwrap_or(b.len())
}

pub(super) fn canonical_cwe(raw: &str) -> Option<u32> {
    let re = Regex::new(r"^(?i)CWE-(\d+)$").expect("static regex");
    re.captures(raw.trim())
        .and_then(|c| c[1].parse::<u32>().ok())
}

// ---------------------------------------------------------------------------
// Structural skeleton (rename-proof clone detection)
// ---------------------------------------------------------------------------

/// Token stream with identifiers, strings and numbers abstracted, keeping only
/// control keywords and called names. Two files that differ only by variable,
/// parameter, function or literal renames have the same skeleton, which the
/// call-name overlap cannot see when a copy is padded with extra calls.
pub(super) fn skeleton(source: &str, ext: &str) -> Vec<String> {
    const KEYWORDS: &[&str] = &[
        "if", "else", "for", "while", "switch", "case", "return", "try", "catch", "except",
        "finally", "function", "fn", "def", "func", "match", "await", "async", "const", "let",
        "var", "new", "throw", "raise", "defer", "go", "struct", "class", "import", "from",
        "unsafe", "with", "yield", "break", "continue", "null", "nil", "None", "true", "false",
    ];
    let re = Regex::new(
        r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`|[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|\S"#,
    )
    .expect("static regex");
    let text = strip_comments(source, ext);
    let toks: Vec<&str> = re.find_iter(&text).map(|m| m.as_str()).collect();
    let mut out = Vec::with_capacity(toks.len());
    for (i, t) in toks.iter().enumerate() {
        let first = t.chars().next().unwrap_or(' ');
        let next_is_call = toks.get(i + 1) == Some(&"(");
        if matches!(first, '"' | '\'' | '`') {
            out.push("STR".to_string());
        } else if first.is_ascii_digit() {
            out.push("NUM".to_string());
        } else if first.is_alphabetic() || first == '_' {
            if KEYWORDS.contains(t) || next_is_call {
                out.push((*t).to_string());
            } else {
                out.push("ID".to_string());
            }
        } else {
            out.push((*t).to_string());
        }
    }
    out
}
