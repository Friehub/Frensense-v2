// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::{
    advisory_ids, bare_engine_verdicts, check_cross_family, classify, find_registry, jaccard,
    lang_of, lint_metadata, load_advisories, load_registry, nearest_engine_class, shingles, tokens,
    walk, Ctx, FamilyEvidence, FamilyGroup, FamilyRow, Issue, Kind, Level, Options, Report,
    Variant, ENGINE_CLASS_IDS, GENERIC_VERBS, SYNTHETIC_PREFIXES,
};
use crate::extract::corpus_block::{
    parse_corpus_block as parse_block, CORPUS_METADATA_HEADER_LINES,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
/// Run the lint over `corpus`.
pub fn run(corpus: &Path, opts: &Options) -> Result<Report, String> {
    let registry = load_registry(&find_registry(corpus, &opts.classes)?)?;

    // 1. Collect and group variants by (stem, language).
    let mut groups: BTreeMap<(String, String), FamilyGroup> = BTreeMap::new();
    for path in walk(corpus)? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // The registry's own key, not `path.extension()`: compound
        // extensions (`component.html`) are how Angular templates are
        // claimed, and lint must group the same files the build does.
        let Some(ext) = crate::extract::family::registry_ext(&path).map(str::to_string) else {
            continue;
        };
        let Some((stem, kind)) = classify(name) else {
            continue;
        };
        let source = std::fs::read_to_string(&path).unwrap_or_default();
        let (block, marker_line) = parse_block(&source, &ext, CORPUS_METADATA_HEADER_LINES);
        let lang = lang_of(&ext);
        let rel = path
            .strip_prefix(corpus)
            .unwrap_or(&path)
            .display()
            .to_string();
        groups
            .entry((stem.clone(), lang.clone()))
            .or_insert_with(|| FamilyGroup {
                stem,
                lang: lang.clone(),
                variants: Vec::new(),
            })
            .variants
            .push(Variant {
                rel,
                ext,
                kind,
                source,
                block,
                marker_line,
            });
    }

    let mut report = Report::default();

    // Same stem across languages: the bundler would silently split it.
    let mut by_stem: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for g in groups.values() {
        by_stem.entry(&g.stem).or_default().push(&g.lang);
    }
    for (stem, langs) in &by_stem {
        if langs.len() > 1 {
            report.issues.push(Issue {
                code: "S006",
                level: Level::Error,
                family: (*stem).to_string(),
                file: None,
                message: format!(
                    "stem is used by several languages ({}): prefix it with the language so each family is unambiguous",
                    langs.join(", ")
                ),
            });
        }
    }

    // A sanitizer name declared in more than one language is a bare,
    // ubiquitous name by definition: the same spelling means different
    // things in different ecosystems, so it needs an explicit package
    // scope per language (or a language-qualified name).
    let mut sanitizer_langs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for g in groups.values() {
        if let Some(v) = g.variants.iter().find(|v| v.kind == Kind::Positive) {
            if let Some(block) = &v.block {
                if let Some(value) = block.get("sanitizer") {
                    for name in value
                        .split([',', ' '])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        sanitizer_langs
                            .entry(name.to_ascii_lowercase())
                            .or_default()
                            .insert(g.lang.clone());
                    }
                }
            }
        }
    }
    for (name, langs) in sanitizer_langs.iter().filter(|(_, l)| l.len() > 1) {
        report.issues.push(Issue {
            code: "S023",
            level: Level::Error,
            family: name.clone(),
            file: None,
            message: format!(
                "sanitizer `{name}` is declared across languages ({}): a bare name that spans ecosystems needs a package/receiver scope",
                langs.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        });
    }

    let advisories = match &opts.advisories {
        Some(p) => Some(load_advisories(p)?),
        None => None,
    };
    let mut cited: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    // 2. Optional engine verdicts, keyed by (stem, lang).
    let verdicts = if opts.gate {
        bare_engine_verdicts(corpus)
    } else {
        BTreeMap::new()
    };
    let baselines: BTreeMap<(String, String), (bool, bool)> = verdicts
        .iter()
        .map(|(k, v)| (k.clone(), (v.pos, v.neg)))
        .collect();

    // 3. Per-family checks.
    let mut rows: Vec<FamilyEvidence> = Vec::new();
    for ((stem, lang), g) in &groups {
        let mut cx = Ctx {
            issues: Vec::new(),
            family: stem,
        };
        let positives = g.of(Kind::Positive);
        let negatives = g.of(Kind::Negative);
        let held_pos = g.of(Kind::HeldoutPositive);
        let held_neg = g.of(Kind::HeldoutNegative);

        // --- structure ---
        if positives.is_empty() && !negatives.is_empty() {
            cx.err("S002", None, "negative file(s) without a positive");
        }
        if negatives.is_empty() && !positives.is_empty() {
            cx.err("S001", None, "positive file(s) without a negative");
        }
        if positives.is_empty() && (!held_pos.is_empty() || !held_neg.is_empty()) {
            cx.err(
                "S003",
                None,
                "held-out file(s) without a training pair: there is nothing to generalize from",
            );
        }
        let has_heldout = !held_pos.is_empty() && !held_neg.is_empty();
        if held_pos.is_empty() != held_neg.is_empty() {
            cx.err(
                "S005",
                None,
                "held-out pair is incomplete: it needs both a held-out positive and a held-out negative",
            );
        } else if !has_heldout && !positives.is_empty() {
            let msg = "no held-out pair: a family without one makes no generalization claim";
            if opts.require_heldout {
                cx.err("S004", None, msg);
            } else {
                cx.warn("S004", None, msg);
            }
        }

        // --- marker placement ---
        for v in negatives.iter().chain(&held_pos).chain(&held_neg) {
            if v.marker_line.is_some() {
                let what = if v.kind == Kind::Negative {
                    "negative"
                } else {
                    "held-out"
                };
                cx.err(
                    "S010",
                    Some(&v.rel),
                    format!("{what} file carries a [frensense] block; only training positives may"),
                );
            }
        }
        for v in &positives {
            match (&v.block, v.marker_line) {
                (None, None) => cx.err(
                    "S012",
                    Some(&v.rel),
                    "positive has no [frensense] metadata block",
                ),
                (None, Some(line)) => cx.err(
                    "S013",
                    Some(&v.rel),
                    format!(
                        "[frensense] marker at line {line} is outside the first {CORPUS_METADATA_HEADER_LINES} lines or after code, so the bundler ignores it"
                    ),
                ),
                _ => {}
            }
        }

        // --- metadata: every positive is linted; the first one with a block
        // is what the bundler reads, and the others must agree with it ---
        let mut class_id: Option<String> = None;
        let mut purpose: Option<String> = None;
        let mut shapes: BTreeSet<String> = BTreeSet::new();
        let mut first_cwe: Option<String> = None;
        let mut first_file: Option<String> = None;
        for v in &positives {
            let Some(b) = v.block.as_ref() else { continue };
            let file = Some(v.rel.as_str());
            let is_first = first_file.is_none();
            let (mut c2, mut p2, mut s2) = (None, None, BTreeSet::new());
            if is_first {
                lint_metadata(
                    &mut cx,
                    file,
                    b,
                    &registry,
                    stem,
                    &mut class_id,
                    &mut purpose,
                    &mut shapes,
                    advisories.as_ref(),
                );
                // Once per family. A class the registry defines but the engine
                // never resolves scopes a learned sanitizer to nothing: the
                // fact is rejected (the safe direction) and the family
                // teaches nothing, with no message saying why.
                if let Some(id) = class_id
                    .as_deref()
                    .filter(|id| !ENGINE_CLASS_IDS.contains(id))
                {
                    let hint = nearest_engine_class(id)
                        .map(|c| format!("; did you mean `{c}`?"))
                        .unwrap_or_default();
                    cx.warn(
                        "C007",
                        file,
                        format!(
                            "class `{id}` is not one the engine resolves for a sink, so a sanitizer learned from this family is scoped to it and can never cut{hint} (engine classes: {})",
                            ENGINE_CLASS_IDS.join(", ")
                        ),
                    );
                }
                first_cwe = b.get("cwe").map(|c| c.trim().to_ascii_uppercase());
                first_file = Some(v.rel.clone());
            } else {
                lint_metadata(
                    &mut cx,
                    file,
                    b,
                    &registry,
                    stem,
                    &mut c2,
                    &mut p2,
                    &mut s2,
                    advisories.as_ref(),
                );
                let first = first_file.clone().unwrap_or_default();
                if c2 != class_id {
                    cx.err(
                        "M008",
                        file,
                        format!("class differs from `{first}`; one family is one class"),
                    );
                }
                if p2 != purpose {
                    cx.err("M008", file, format!("purpose differs from `{first}`"));
                }
                if b.get("cwe").map(|c| c.trim().to_ascii_uppercase()) != first_cwe {
                    cx.err("M008", file, format!("cwe differs from `{first}`"));
                }
            }

            // Trigger naming.
            if let Some(call) = b.get("check-call") {
                let lower = call.to_ascii_lowercase();
                if SYNTHETIC_PREFIXES.iter().any(|p| lower.starts_with(p)) {
                    cx.warn(
                        "D005",
                        file,
                        format!(
                            "check-call `{call}` reads like a test double; use the real API name"
                        ),
                    );
                }
                if GENERIC_VERBS.contains(&lower.as_str()) && b.get("package").is_none() {
                    cx.err(
                        "E040",
                        file,
                        format!(
                            "check-call `{call}` is an everyday method name; add `package:` so it does not fire on unrelated code"
                        ),
                    );
                }
            }
            if let Some(src) = b.get("source") {
                for id in advisory_ids(src) {
                    cited.entry(id).or_default().insert(stem.clone());
                }
            }
        }

        // --- tautology / copy checks ---
        if let (Some(p), Some(n)) = (positives.first(), negatives.first()) {
            if tokens(&p.source, &p.ext)
                .iter()
                .zip(tokens(&n.source, &n.ext).iter())
                .all(|(a, b)| a == b)
                && tokens(&p.source, &p.ext).len() == tokens(&n.source, &n.ext).len()
            {
                cx.err(
                    "D003",
                    Some(&n.rel),
                    "negative is identical to the positive once comments are removed: it contains no fix",
                );
            }
        }
        if let Some(h) = held_pos.first() {
            let hs = shingles(&tokens(&h.source, &h.ext), 3);
            for p in &positives {
                let sim = jaccard(&hs, &shingles(&tokens(&p.source, &p.ext), 3));
                if sim >= opts.heldout_threshold {
                    cx.err(
                        "D004",
                        Some(&h.rel),
                        format!(
                            "held-out positive is {:.0}% similar to `{}`; it must be structurally different (different sink, wrapper depth, source or control flow)",
                            sim * 100.0,
                            p.rel
                        ),
                    );
                }
            }
        }

        // --- purpose versus the bare engine ---
        if let (Some(purpose), Some(&(pos_alerts, neg_alerts))) = (
            purpose.as_deref(),
            baselines.get(&(stem.clone(), lang.clone())),
        ) {
            let anchor = pos_alerts && !neg_alerts;
            match purpose {
                "anchor" if !anchor => cx.err(
                    "PU002",
                    None,
                    format!(
                        "declared anchor but the bare engine does not separate the pair (positive alerts: {pos_alerts}, negative alerts: {neg_alerts}); it teaches something, so declare knowledge or precision"
                    ),
                ),
                "knowledge" if pos_alerts => cx.err(
                    "PU001",
                    None,
                    "declared knowledge but the bare engine already alerts on the positive; it adds no fact, so declare anchor (or fix the positive so it exercises a gap)",
                ),
                "precision" if !neg_alerts => cx.err(
                    "PU003",
                    None,
                    "declared precision but the bare engine already leaves the negative silent; there is no false positive to remove",
                ),
                _ => {}
            }
        }

        // --- teachability versus the replay gate ---
        // A family can satisfy every purpose check and still contribute
        // nothing: the premise holds (knowledge/positive silent, or
        // precision/negative noisy) yet no proposed fact separates the pair,
        // so the gate publishes nothing from it and the bundle scans both
        // twins as the bare engine did. Anchors are exempt - teaching nothing
        // is their whole point - and the two purpose errors above already
        // cover the states where the declared premise is false.
        if let (Some(declared), Some(v)) = (
            purpose.as_deref(),
            verdicts.get(&(stem.clone(), lang.clone())),
        ) {
            let premise_holds = match declared {
                "knowledge" => !v.pos,
                "precision" => v.neg,
                _ => false,
            };
            // `expect: none` is the author saying the positive reports nothing,
            // so teaching nothing is the family's job, not a defect: `--strict`
            // must not fail it for that alone.
            let expects_none = positives
                .first()
                .and_then(|p| p.block.as_ref())
                .and_then(|b| b.get("expect"))
                .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("none")));
            if premise_holds && !expects_none {
                if let Some(why) = v.teachability_gap() {
                    cx.warn(
                        "PU004",
                        None,
                        format!(
                            "declared {declared} but the bundle would learn nothing from this family: {why}"
                        ),
                    );
                }
            }
        }

        let errors = cx.issues.iter().filter(|i| i.level == Level::Error).count();
        report.families.push(FamilyRow {
            family: stem.clone(),
            lang: lang.clone(),
            class: class_id.clone(),
            purpose: purpose.clone(),
            has_heldout,
            errors,
        });
        if let Some(p) = positives.first() {
            rows.push((
                stem.clone(),
                lang.clone(),
                class_id,
                shapes,
                p.ext.clone(),
                p.source.clone(),
            ));
        }
        report.issues.extend(cx.issues);
    }

    check_cross_family(&mut report, &rows, &verdicts, &cited, opts);
    Ok(report)
}
