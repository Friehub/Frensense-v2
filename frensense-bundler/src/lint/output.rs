// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::{run, Issue, Level, Options, Report};
use std::collections::BTreeMap;
use std::path::PathBuf;
// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// Class x language coverage: `families / knowledge / with held-out`, counting
/// only families with no errors.
pub fn coverage_table(report: &Report) -> String {
    let mut cells: BTreeMap<(String, String), (usize, usize, usize)> = BTreeMap::new();
    for f in report.families.iter().filter(|f| f.errors == 0) {
        let Some(c) = &f.class else { continue };
        let e = cells.entry((c.clone(), f.lang.clone())).or_default();
        e.0 += 1;
        e.1 += usize::from(f.purpose.as_deref() == Some("knowledge"));
        e.2 += usize::from(f.has_heldout);
    }
    let mut out = String::from("class | language | families / knowledge / held-out\n");
    for ((c, l), (n, k, h)) in &cells {
        out.push_str(&format!("{c} | {l} | {n} / {k} / {h}\n"));
    }
    out
}

pub fn render_text(report: &Report) -> String {
    let mut out = String::new();
    let mut by_family: BTreeMap<&str, Vec<&Issue>> = BTreeMap::new();
    for i in &report.issues {
        by_family.entry(&i.family).or_default().push(i);
    }
    for (fam, issues) in by_family {
        out.push_str(&format!("{fam}\n"));
        for i in issues {
            let lvl = match i.level {
                Level::Error => "error",
                Level::Warn => "warn ",
            };
            let loc = i
                .file
                .as_deref()
                .map(|f| format!(" [{f}]"))
                .unwrap_or_default();
            out.push_str(&format!("  {lvl} {}{loc}: {}\n", i.code, i.message));
        }
    }
    out.push_str(&format!(
        "\n{} families, {} errors, {} warnings\n",
        report.families.len(),
        report.errors(),
        report.warnings()
    ));
    out
}

const USAGE: &str = "\
Usage: frensense lint <corpus_dir> [options]
       frensense-bundler lint <corpus_dir> [options]   (same entry point)

Checks every family against the class registry, file layout, provenance,
cross-family diversity and (by default) the bare engine's verdict on its
declared purpose, plus whether the replay gate could learn a fact from the
family at all (PU004, with the candidate and engine verdict that block it).
Exits 1 when any error is found.

Options:
  --classes <file>        bug_classes.json (default: next to or above the corpus)
  --advisories <file>     offline advisory index; cited ids must exist and match the CWE
  --strict                treat warnings as errors
  --require-heldout       a family without a held-out pair is an error
  --no-gate               skip the bare-engine purpose check (no scan)
  --dup-threshold <0..1>  near-duplicate call overlap (default 0.8)
  --json                  machine-readable report on stdout
  --coverage              print the class x language coverage table
  -h, --help              this help";

/// CLI entry: `args` are the arguments after `lint`. Returns the exit code.
pub fn cli(args: &[String]) -> i32 {
    let mut corpus: Option<PathBuf> = None;
    let mut opts = Options::default();
    let (mut strict, mut json, mut coverage) = (false, false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                crate::output::outln!("{USAGE}");
                return 0;
            }
            "--strict" => strict = true,
            "--json" => json = true,
            "--coverage" => coverage = true,
            "--require-heldout" => opts.require_heldout = true,
            "--no-gate" => opts.gate = false,
            "--classes" => match it.next() {
                Some(v) => opts.classes = Some(PathBuf::from(v)),
                None => return usage_error("missing value for --classes"),
            },
            "--advisories" => match it.next() {
                Some(v) => opts.advisories = Some(PathBuf::from(v)),
                None => return usage_error("missing value for --advisories"),
            },
            "--dup-threshold" => match it.next().and_then(|v| v.parse::<f64>().ok()) {
                Some(v) if (0.0..=1.0).contains(&v) => opts.dup_threshold = v,
                _ => return usage_error("--dup-threshold needs a number in 0..1"),
            },
            other if other.starts_with('-') => {
                return usage_error(&format!("unknown flag: {other}"));
            }
            other => {
                if corpus.is_some() {
                    return usage_error(&format!("unexpected extra argument: {other}"));
                }
                corpus = Some(PathBuf::from(other));
            }
        }
    }
    let Some(corpus) = corpus else {
        return usage_error("missing <corpus_dir>");
    };
    let report = match run(&corpus, &opts) {
        Ok(r) => r,
        Err(e) => {
            crate::output::errln!("Error: {e}");
            return 2;
        }
    };
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => crate::output::outln!("{s}"),
            Err(e) => {
                crate::output::errln!("Error: {e}");
                return 2;
            }
        }
    } else {
        print!("{}", render_text(&report));
        if coverage {
            crate::output::outln!("\n{}", coverage_table(&report));
        }
    }
    let failed = report.errors() > 0 || (strict && report.warnings() > 0);
    i32::from(failed)
}

fn usage_error(msg: &str) -> i32 {
    crate::output::errln!("Error: {msg}\n{USAGE}");
    2
}
