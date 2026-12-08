// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::{call_set, jaccard, shingles, skeleton, Ctx, Issue, Level, Options, Report, Verdict};
use std::collections::{BTreeMap, BTreeSet};
pub(super) type FamilyEvidence = (
    String,
    String,
    Option<String>,
    BTreeSet<String>,
    String,
    String,
);

pub(super) fn check_cross_family(
    report: &mut Report,
    rows: &[FamilyEvidence],
    verdicts: &BTreeMap<(String, String), Verdict>,
    cited: &BTreeMap<String, BTreeSet<String>>,
    opts: &Options,
) {
    check_shape_and_similarity(report, rows, opts);
    check_semantic_duplicates(report, verdicts);
    check_shared_advisories(report, cited);
}

fn check_shape_and_similarity(report: &mut Report, rows: &[FamilyEvidence], opts: &Options) {
    let mut seen: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        if let Some(c) = &r.2 {
            seen.entry((c.clone(), r.1.clone())).or_default().push(i);
        }
    }
    for ((class, lang), idxs) in &seen {
        for (n, &j) in idxs.iter().enumerate() {
            for &i in &idxs[..n] {
                let (a, b) = (&rows[i], &rows[j]);
                let mut cx = Ctx {
                    issues: Vec::new(),
                    family: &b.0,
                };
                if !a.3.is_empty() && a.3 == b.3 {
                    cx.err(
                        "D002",
                        None,
                        format!(
                            "same shape tags as `{}` in class {class} ({lang}); a second copy of one shape is one family, not two",
                            a.0
                        ),
                    );
                }
                let (ca, cb) = (call_set(&a.5, &a.4), call_set(&b.5, &b.4));
                if ca.len() >= 4 && cb.len() >= 4 {
                    let sim = jaccard(&ca, &cb);
                    if sim >= opts.dup_threshold {
                        cx.err(
                            "D001",
                            None,
                            format!(
                                "positive shares {:.0}% of its calls with `{}` in class {class} ({lang}); near-duplicates make a fact look `confirmed` without independent evidence",
                                sim * 100.0,
                                a.0
                            ),
                        );
                    }
                }
                let (ka, kb) = (
                    shingles(&skeleton(&a.5, &a.4), 4),
                    shingles(&skeleton(&b.5, &b.4), 4),
                );
                if ka.len() >= 8 && kb.len() >= 8 {
                    let sim = jaccard(&ka, &kb);
                    if sim >= opts.clone_threshold {
                        cx.err(
                            "D008",
                            None,
                            format!(
                                "positive is a {:.0}% structural clone of `{}` in class {class} ({lang}) once names and literals are abstracted: a renamed copy",
                                sim * 100.0,
                                a.0
                            ),
                        );
                    }
                }
                report.issues.extend(cx.issues);
            }
        }
    }
}

fn check_semantic_duplicates(report: &mut Report, verdicts: &BTreeMap<(String, String), Verdict>) {
    // Compare across classes because a fact does not know which class it was
    // filed under.
    let mut by_lang: BTreeMap<&str, Vec<(&str, &BTreeSet<String>)>> = BTreeMap::new();
    for ((stem, lang), v) in verdicts {
        if !v.taught.is_empty() {
            by_lang.entry(lang).or_default().push((stem, &v.taught));
        }
    }
    for (lang, fams) in &by_lang {
        for (n, (b, fb)) in fams.iter().enumerate() {
            for (a, fa) in &fams[..n] {
                let (code, level, what) = if fa == fb {
                    ("D006", Level::Error, "teaches exactly the same facts as")
                } else if fb.is_subset(fa) {
                    ("D007", Level::Warn, "teaches nothing beyond")
                } else if fa.is_subset(fb) {
                    // Report against the smaller family.
                    report.issues.push(Issue {
                        code: "D007",
                        level: Level::Warn,
                        family: (*a).to_string(),
                        file: None,
                        message: format!(
                            "teaches nothing beyond `{b}` ({lang}); its facts are a subset"
                        ),
                    });
                    continue;
                } else {
                    continue;
                };
                report.issues.push(Issue {
                    code,
                    level,
                    family: (*b).to_string(),
                    file: None,
                    message: format!("{what} `{a}` ({lang}): the replay gate will credit one fact to two families"),
                });
            }
        }
    }
}

fn check_shared_advisories(report: &mut Report, cited: &BTreeMap<String, BTreeSet<String>>) {
    // Variants may share an advisory, but they are one source of evidence.
    for (id, stems) in cited {
        if stems.len() > 1 {
            for stem in stems {
                report.issues.push(Issue {
                    code: "P008",
                    level: Level::Warn,
                    family: stem.clone(),
                    file: None,
                    message: format!(
                        "{id} is also cited by {}; one advisory is one bug, so these count as one source of evidence",
                        stems.iter().filter(|s| *s != stem).cloned().collect::<Vec<_>>().join(", ")
                    ),
                });
            }
        }
    }
}
