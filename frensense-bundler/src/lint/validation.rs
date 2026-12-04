// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::{
    advisory_ids, canonical_cwe, edit_distance, Advisory, ClassDef, Issue, Level, KNOWN_KEYS,
};
use crate::extract::corpus_block::CorpusBlock as Block;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
/// Keys every training positive must carry.
const REQUIRED_KEYS: &[&str] = &["observation", "impact", "improvement", "cwe", "severity"];

const PURPOSES: &[&str] = &["knowledge", "precision", "anchor"];

/// Sanitizer names too common to be safe without a package or receiver
/// scope. `isURL`, `quote` and `escape` mean different things in different
/// libraries; an unscoped fact keyed on one of them silences unrelated code.
pub(crate) const UBIQUITOUS_SANITIZERS: &[&str] = &[
    "isurl",
    "is_url",
    "quote",
    "escape",
    "encode",
    "encodeuri",
    "encode_uri",
    "sanitize",
    "validate",
    "check",
    "clean",
    "filter",
    "test",
    "parse",
    "format",
    "normalize",
    "purify",
    "strip",
    "trim",
    "replace",
    "decode",
    "unquote",
];

/// Calls that are everyday method names. A fact keyed on one of these without
/// a package or receiver fires across unrelated code.
pub(super) const GENERIC_VERBS: &[&str] = &[
    "get", "set", "put", "post", "delete", "send", "write", "read", "run", "call", "execute",
    "query", "open", "close", "add", "update", "push", "load", "join",
];

/// Names that read as a test double rather than a real API.
pub(super) const SYNTHETIC_PREFIXES: &[&str] = &[
    "vuln",
    "unsafe_",
    "safe_",
    "insecure_",
    "bad_",
    "good_",
    "fixed_",
    "patched_",
    "fake_",
    "dummy_",
    "sink_",
    "source_",
];

pub(super) struct Ctx<'a> {
    pub(super) issues: Vec<Issue>,
    pub(super) family: &'a str,
}

impl Ctx<'_> {
    pub(super) fn push(
        &mut self,
        code: &'static str,
        level: Level,
        file: Option<&str>,
        msg: String,
    ) {
        self.issues.push(Issue {
            code,
            level,
            family: self.family.to_string(),
            file: file.map(str::to_string),
            message: msg,
        });
    }
    pub(super) fn err(&mut self, code: &'static str, file: Option<&str>, msg: impl Into<String>) {
        self.push(code, Level::Error, file, msg.into());
    }
    pub(super) fn warn(&mut self, code: &'static str, file: Option<&str>, msg: impl Into<String>) {
        self.push(code, Level::Warn, file, msg.into());
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lint_metadata(
    cx: &mut Ctx<'_>,
    file: Option<&str>,
    b: &Block,
    registry: &BTreeMap<String, ClassDef>,
    stem: &str,
    class_out: &mut Option<String>,
    purpose_out: &mut Option<String>,
    shapes_out: &mut BTreeSet<String>,
    advisories: Option<&BTreeMap<String, Advisory>>,
) {
    // Required keys.
    for k in REQUIRED_KEYS {
        if b.get(k).is_none() {
            cx.err("M001", file, format!("missing required key `{k}`"));
        }
    }
    // Unknown and duplicate keys.
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    for (k, _, line) in &b.entries {
        if !KNOWN_KEYS.contains(&k.as_str()) {
            let hint = KNOWN_KEYS
                .iter()
                .filter(|known| edit_distance(k, known) <= 2)
                .min_by_key(|known| edit_distance(k, known));
            let msg = match hint {
                Some(h) => format!("unknown key `{k}` at line {line}; did you mean `{h}`?"),
                None => format!("unknown key `{k}` at line {line}"),
            };
            cx.err("M004", file, msg);
        }
        if !seen_keys.insert(k.as_str()) && !matches!(k.as_str(), "guard" | "require-arg-key") {
            cx.warn("M007", file, format!("key `{k}` appears more than once"));
        }
    }
    // Prose quality.
    for k in ["observation", "impact", "improvement"] {
        if let Some(v) = b.get(k) {
            if v.len() < 20 || v.contains("TODO") || v.contains('<') {
                cx.err(
                    "M005",
                    file,
                    format!("`{k}` is a placeholder or too short to be advisory text: {v:?}"),
                );
            }
        }
    }
    // Severity and numeric fields.
    if let Some(s) = b.get("severity") {
        if frensense_lang::severity::Severity::parse_label(s).is_none() {
            cx.err(
                "M003",
                file,
                format!(
                    "severity `{s}` is not one of {}",
                    frensense_lang::severity::SEVERITY_LABELS.join(", ")
                ),
            );
        }
    }
    if let Some(v) = b.get("cvss") {
        match v.parse::<f32>() {
            Ok(n) if (0.0..=10.0).contains(&n) => {}
            _ => cx.err("M006", file, format!("cvss `{v}` is not a number in 0..10")),
        }
    }

    // CWE.
    let cwe_raw = b.get("cwe");
    let cwe_num = cwe_raw.and_then(canonical_cwe);
    if let Some(raw) = cwe_raw {
        match cwe_num {
            None => cx.err(
                "M002",
                file,
                format!("cwe `{raw}` is not of the form CWE-<number>"),
            ),
            Some(n) => {
                if raw.trim() != format!("CWE-{n}") {
                    cx.warn(
                        "M002",
                        file,
                        format!("cwe `{raw}` is not canonical; write CWE-{n}"),
                    );
                }
            }
        }
    }

    // Class.
    match b.get("class") {
        None => cx.err(
            "C001",
            file,
            "missing `class:`; every family maps to exactly one class id",
        ),
        Some(id) => match registry.get(id) {
            None => {
                let hint = registry
                    .keys()
                    .min_by_key(|k| edit_distance(id, k))
                    .filter(|k| edit_distance(id, k) <= 3);
                let msg = match hint {
                    Some(h) => format!("unknown class `{id}`; did you mean `{h}`?"),
                    None => format!("unknown class `{id}` (not in the class registry)"),
                };
                cx.err("C002", file, msg);
            }
            Some(def) => {
                *class_out = Some(id.to_string());
                if let Some(n) = cwe_num {
                    let allowed: Vec<u32> = std::iter::once(def.cwe.as_str())
                        .chain(def.related_cwe.iter().map(String::as_str))
                        .filter_map(canonical_cwe)
                        .collect();
                    if !allowed.contains(&n) {
                        cx.err(
                            "C003",
                            file,
                            format!(
                                "CWE-{n} does not belong to class `{id}` (expects {}{})",
                                def.cwe,
                                if def.related_cwe.is_empty() {
                                    String::new()
                                } else {
                                    format!(", related {}", def.related_cwe.join(", "))
                                }
                            ),
                        );
                    }
                }
            }
        },
    }

    // Purpose.
    match b.get("purpose") {
        None => cx.err(
            "C005",
            file,
            "missing `purpose:` (knowledge, precision or anchor)",
        ),
        Some(p) => {
            let p = p.to_ascii_lowercase();
            if PURPOSES.contains(&p.as_str()) {
                *purpose_out = Some(p);
            } else {
                cx.err(
                    "C005",
                    file,
                    format!("purpose `{p}` is not one of {}", PURPOSES.join(", ")),
                );
            }
        }
    }

    // Sanitizer scope: a declared sanitizer must carry a package/receiver
    // scope when its bare name is a common word, and a class scope is
    // mandatory on every learned sanitizer (the engine only clears a sink of
    // a matching class, so a classless declaration teaches nothing safely).
    if let Some(value) = b.get("sanitizer") {
        let scoped = b.get("package").is_some() || b.get("source").is_some();
        for name in value
            .split([',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let lower = name.to_ascii_lowercase();
            if !scoped
                && (UBIQUITOUS_SANITIZERS.contains(&lower.as_str())
                    || GENERIC_VERBS.contains(&lower.as_str()))
            {
                cx.err(
                    "S020",
                    file,
                    format!(
                        "sanitizer `{name}` is a ubiquitous name and has no package/receiver scope; \
                         declare `package:` (e.g. validator) or use the qualified name"
                    ),
                );
            }
        }
    }

    // Policies are authored, never inferred. A policy whose trigger is a
    // common call name needs a package scope for the same reason a sink does.
    if b.get("policy").is_some() {
        let authored = b.get("policy").is_some_and(|v| {
            matches!(v.to_ascii_lowercase().as_str(), "authored" | "true" | "yes")
        });
        if !authored {
            cx.err(
                "S021",
                file,
                "`policy:` must be `authored`; policies are never inferred from a family diff",
            );
        }
        let trigger = b.get("check-call").map(|s| s.trim().to_ascii_lowercase());
        if let Some(trigger) = trigger {
            if GENERIC_VERBS.contains(&trigger.as_str()) && b.get("package").is_none() {
                cx.err(
                    "S022",
                    file,
                    format!(
                        "policy trigger `{trigger}` is a common call name and has no `package:` scope"
                    ),
                );
            }
        }
    }

    // Policy tier and lifecycle must be from the known vocabularies: the
    // loader caps tiers per trust level but must not have to guess what an
    // unknown string meant, and a typo in `status:` could silently keep a
    // retired rule firing.
    const TIERS: &[&str] = &["stable", "beta", "experimental", "hygiene"];
    const STATUSES: &[&str] = &["active", "deprecated", "removed"];
    if let Some(tier) = b.get("tier") {
        let tier = tier.trim().to_ascii_lowercase();
        if !TIERS.contains(&tier.as_str()) {
            cx.err(
                "S024",
                file,
                format!("tier `{tier}` is not one of {}", TIERS.join(", ")),
            );
        }
    }
    if let Some(status) = b.get("status") {
        let status = status.trim().to_ascii_lowercase();
        if !STATUSES.contains(&status.as_str()) {
            cx.err(
                "S024",
                file,
                format!("status `{status}` is not one of {}", STATUSES.join(", ")),
            );
        }
    }

    // Shape tags: required for knowledge families, recommended otherwise.
    if let Some(s) = b.get("shape") {
        for t in s.split(',') {
            let t = t.trim().to_ascii_lowercase();
            if !t.is_empty() {
                shapes_out.insert(t);
            }
        }
    }
    if shapes_out.is_empty() {
        if purpose_out.as_deref() == Some("knowledge") {
            cx.err(
                "C006",
                file,
                "knowledge families must declare `shape:` tags so diversity can be checked",
            );
        } else {
            cx.warn("C006", file, "no `shape:` tags");
        }
    }

    // Provenance.
    lint_source(cx, file, b.get("source"), stem, advisories, cwe_num);
}

fn lint_source(
    cx: &mut Ctx<'_>,
    file: Option<&str>,
    source: Option<&str>,
    stem: &str,
    advisories: Option<&BTreeMap<String, Advisory>>,
    cwe_num: Option<u32>,
) {
    let Some(src) = source else {
        cx.err(
            "P001",
            file,
            "missing `source:`; give `<advisory id>, <https url>, <SPDX license>` or `synthetic: <reason>`",
        );
        return;
    };
    if let Some(reason) = src
        .strip_prefix("synthetic:")
        .or_else(|| src.strip_prefix("Synthetic:"))
    {
        if reason.trim().len() < 10 {
            cx.err(
                "P002",
                file,
                "`synthetic:` needs a reason of at least 10 characters",
            );
        }
        return;
    }
    let id_re = Regex::new(
        r"(?i)(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|OSV-\d{4}-\d+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4})",
    )
    .expect("static regex");
    if !id_re.is_match(src) {
        cx.err(
            "P002",
            file,
            format!("`source` has no recognizable advisory id: {src:?}"),
        );
    }
    if !src.contains("https://") {
        cx.err(
            "P002",
            file,
            "`source` has no https:// link to the advisory or fix commit",
        );
    }
    if src.split(',').count() < 3 || src.split(',').nth(2).is_none_or(|l| l.trim().is_empty()) {
        cx.warn(
            "P003",
            file,
            "`source` has no license; add the SPDX license of the code the repro was modeled on",
        );
    }
    // Link host must fit the advisory database the id belongs to.
    for id in advisory_ids(src) {
        let host_ok = |hosts: &[&str]| hosts.iter().any(|h| src.contains(h));
        if id.starts_with("GHSA-") && !host_ok(&["github.com"]) {
            cx.warn(
                "P007",
                file,
                format!("{id} should link to github.com/advisories"),
            );
        }
        if id.starts_with("RUSTSEC-") && !host_ok(&["rustsec.org", "github.com"]) {
            cx.warn("P007", file, format!("{id} should link to rustsec.org"));
        }
        // Offline verification against the advisory index.
        if let Some(index) = advisories {
            match index.get(&id) {
                None => cx.err(
                    "P005",
                    file,
                    format!(
                        "{id} is not in the advisory index; it may not exist, or the index is stale"
                    ),
                ),
                Some(adv) => {
                    let listed: Vec<u32> =
                        adv.cwe.iter().filter_map(|c| canonical_cwe(c)).collect();
                    if let (Some(n), false) = (cwe_num, listed.is_empty()) {
                        if !listed.contains(&n) {
                            cx.err(
                                "P006",
                                file,
                                format!(
                                    "{id} is filed under {} but the family claims CWE-{n}",
                                    adv.cwe.join(", ")
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
    // A stem that names a CVE must be backed by the same CVE.
    let stem_re = Regex::new(r"(?i)cve_(\d{4})_(\d{4,})").expect("static regex");
    if let Some(c) = stem_re.captures(stem) {
        let want = format!("CVE-{}-{}", &c[1], &c[2]);
        if !src.to_ascii_uppercase().contains(&want) {
            cx.err(
                "P004",
                file,
                format!("family name claims {want} but `source` does not cite it"),
            );
        }
    }
}
