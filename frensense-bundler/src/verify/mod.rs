// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Post-build verification: `frensense bundle verify <corpus> <out.frc>`.
//!
//! Every fact in a bundle was proven *during* extraction, against the tables
//! the gate built in memory. That is not the same claim as "the shipped bytes
//! still flip the corpus when a consumer loads them": a payload round-trip can
//! drop a side table, a language-keyed fact can land under the wrong key, and a
//! pattern the gate approved can arm nothing once scopes are joined.
//!
//! So this pass reloads the `.frc` through [`crate::format::load_bundle`],
//! rebuilds the consumer tables from what it found (facts, sanitizer scopes,
//! sink roles, source patterns), and re-scans the corpus with them:
//!
//! * each family's positive must alert and its negative must stay quiet;
//! * held-out variants (`*_heldout_positive*`) make the generalization claim a
//!   training pair cannot;
//! * generated variants check that the fact is not tied to one spelling
//!   (renamed binding: still alerts) or to the wrong package (same call on a
//!   decoy package: stays quiet).
//!
//! `expected.json` beside the corpus records known outcomes. A case listed as
//! expected-to-fail that starts passing is a failure too: an expectation is a
//! claim about the engine, and only a stale one passes silently.
//!
//! Diagnostics carry codes so a silent drop is nameable: `V001` a family the
//! bundle claims to teach no longer separates, `V002` a family that teaches
//! nothing, `V003` a stale expectation, `V004` a file verification skipped.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::{
    apply_language_entries, fact_table_from_entries_with, languages_for_exts,
    tables_from_exts_with_pack, FactTable, Provenance,
};
use frensense_engine::analysis::taint::role::SinkRole;

use crate::extract::gate::PreparedFamily;
use crate::extract::{group_families, Family};
use crate::format::{load_bundle, LoadedBundle};

use consumer::{consumer_tables, consumer_tables_for, heldout_files, load_expected};
use variants::{push_case, variants};

mod consumer;
#[cfg(test)]
mod tests;
mod variants;

/// How a case is expected to behave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Expectation {
    Alerts,
    Quiet,
}

impl Expectation {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "alerts" | "alert" | "pass" | "vulnerable" | "flags" => Some(Self::Alerts),
            "quiet" | "silent" | "fail" | "clean" | "no-alert" => Some(Self::Quiet),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Alerts => "alerts",
            Self::Quiet => "quiet",
        }
    }
}

/// One replayed case: a source that must (or must not) alert under the bundle.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Case {
    /// `family:positive`, `family:negative`, `family:variant:renamed-vars`,
    /// `family:variant:other-package`, or `<file>` for a held-out file.
    pub name: String,
    /// What the corpus claims this case should do.
    pub claims: Expectation,
    /// What the reloaded bundle actually does.
    pub observed: Expectation,
    /// The `expected.json` entry, when one is recorded for this case.
    pub recorded: Option<Expectation>,
}

impl Case {
    /// The corpus's own claim holds.
    fn claim_holds(&self) -> bool {
        self.claims == self.observed
    }

    /// Both directions of a recorded expectation are failures: a known failure
    /// that starts passing means the expectation (or the fix that landed) is
    /// stale, and a passing case that regressed is the regression the file
    /// exists to name.
    fn failure(&self) -> Option<String> {
        if !self.claim_holds() {
            return Some(format!(
                "{}: corpus claims `{}`, the bundle does `{}`",
                self.name,
                self.claims.label(),
                self.observed.label()
            ));
        }
        match self.recorded {
            Some(recorded) if recorded != self.observed => Some(format!(
                "{}: expected.json records `{}`, the bundle does `{}`",
                self.name,
                recorded.label(),
                self.observed.label()
            )),
            _ => None,
        }
    }
}

/// A coded diagnostic. `warning` = informational unless `--strict`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub warning: bool,
}

/// Verification options.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Options {
    /// Treat warnings as failures.
    pub strict: bool,
    /// Where the expectation file lives (default `<corpus>/expected.json`).
    pub expected: Option<PathBuf>,
}

/// The result of one verification run.
#[derive(Debug, Default)]
pub struct Report {
    pub cases: Vec<Case>,
    pub diagnostics: Vec<Diagnostic>,
    /// Bundle facts as the consumer loads them.
    pub effective_facts: usize,
    pub passed: usize,
    pub failed: usize,
}

impl Report {
    /// Failures a non-strict run reports: a broken claim, or a recorded
    /// expectation that no longer holds. Diagnostics are warnings.
    #[must_use]
    pub fn failures(&self) -> Vec<String> {
        self.cases.iter().filter_map(Case::failure).collect()
    }

    /// Whether every claim and recorded expectation holds.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.failed == 0
    }

    /// Warnings a `--strict` run promotes to failures.
    #[must_use]
    pub fn warnings(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.warning).count()
    }
}

/// Reload `bundle` and replay `corpus` against it.
pub fn verify(corpus: &Path, bundle: &Path, options: &Options) -> Result<Report, String> {
    let bytes = std::fs::read(bundle).map_err(|e| format!("read {}: {e}", bundle.display()))?;
    let loaded = load_bundle(&bytes).map_err(|e| format!("load {}: {e}", bundle.display()))?;
    let families = group_families(corpus)?;
    let expected_path = options
        .expected
        .clone()
        .unwrap_or_else(|| corpus.join("expected.json"));
    let recorded = load_expected(&expected_path)?;

    let mut report = Report {
        effective_facts: loaded.effective_learned_facts().len(),
        ..Report::default()
    };
    let mut names: Vec<String> = Vec::new();

    for f in &families {
        let (config, facts) = consumer_tables(&loaded, f);
        let prepared = match PreparedFamily::new(f, &facts) {
            Ok(p) => p,
            Err(e) => {
                report.diagnostics.push(Diagnostic {
                    code: "V004",
                    message: format!("{}: not replayed: {e}", f.id),
                    warning: false,
                });
                continue;
            }
        };
        let (pos_alerts, neg_alerts) = prepared.alert_flags(&config, &facts);
        push_case(
            &mut report,
            &recorded,
            &mut names,
            format!("{}:positive", f.id),
            Expectation::Alerts,
            pos_alerts,
        );
        push_case(
            &mut report,
            &recorded,
            &mut names,
            format!("{}:negative", f.id),
            Expectation::Quiet,
            neg_alerts,
        );

        // The bundle's own claim: a family that shipped a pattern taught
        // something at build time, so its positive separating is not a wish.
        let taught = loaded.patterns.iter().any(|p| p.id == f.id);
        if taught && !pos_alerts {
            report.diagnostics.push(Diagnostic {
                code: "V001",
                message: format!(
                    "{}: the bundle ships facts for this family but its positive no longer alerts",
                    f.id
                ),
                warning: false,
            });
        } else if !taught && !pos_alerts {
            report.diagnostics.push(Diagnostic {
                code: "V002",
                message: format!("{}: teaches nothing and does not alert", f.id),
                warning: true,
            });
        }

        for variant in variants(f) {
            let Ok(vp) = frensense_engine::scan::prepare_with_facts(&variant.files, Some(&facts))
            else {
                report.diagnostics.push(Diagnostic {
                    code: "V004",
                    message: format!("{}: variant `{}` does not parse", f.id, variant.name),
                    warning: true,
                });
                continue;
            };
            let result = frensense_engine::scan::scan_prepared(&vp, &config, &facts);
            let alerts = crate::extract::alerts_with_cwe(&result, prepared.cwe.as_deref());
            push_case(
                &mut report,
                &recorded,
                &mut names,
                format!("{}:variant:{}", f.id, variant.name),
                variant.claims,
                alerts,
            );
        }
    }

    // Held-out variants: the only cases the corpus never learned from.
    replay_heldout(corpus, &loaded, &recorded, &mut report, &mut names);

    // Stale expectations: a recorded case this corpus no longer produces.
    for key in recorded.keys() {
        if !names.contains(key) {
            report.diagnostics.push(Diagnostic {
                code: "V003",
                message: format!(
                    "expected.json records `{key}`, which this corpus no longer produces"
                ),
                warning: true,
            });
        }
    }

    report.passed = report
        .cases
        .iter()
        .filter(|c| c.failure().is_none())
        .count();
    report.failed = report.cases.len() - report.passed;
    Ok(report)
}

/// Replay the held-out files: the only cases the corpus never learned from, so
/// they are the only honest test of what the bundle actually taught.
fn replay_heldout(
    corpus: &Path,
    loaded: &LoadedBundle,
    recorded: &BTreeMap<String, Expectation>,
    report: &mut Report,
    names: &mut Vec<String>,
) {
    for file in heldout_files(corpus) {
        let Some(name) = file.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // The registry key, so a compound extension (`component.html`) is
        // scanned with the spec that claims it.
        let Some(ext) = crate::extract::family::registry_ext(&file).map(str::to_string) else {
            let bare = file.extension().and_then(|e| e.to_str()).unwrap_or("");
            report.diagnostics.push(Diagnostic {
                code: "V004",
                message: format!("{name}: skipped, extension `.{bare}` has no language spec"),
                warning: true,
            });
            continue;
        };
        let Some(spec) = frensense_lang::spec_for_ext(&ext) else {
            report.diagnostics.push(Diagnostic {
                code: "V004",
                message: format!("{name}: skipped, extension `.{ext}` has no language spec"),
                warning: true,
            });
            continue;
        };
        let src = std::fs::read_to_string(&file).unwrap_or_default();
        let claims = if name.contains("_heldout_positive") {
            Expectation::Alerts
        } else {
            Expectation::Quiet
        };
        let exts = [ext.as_str()];
        let (config, facts) = consumer_tables_for(&loaded, &exts);
        let files = vec![(name.to_string(), src, ext.clone())];
        let Ok(vp) = frensense_engine::scan::prepare_with_facts(&files, Some(&facts)) else {
            report.diagnostics.push(Diagnostic {
                code: "V004",
                message: format!("{name}: held-out file does not parse for `{}`", spec.name()),
                warning: true,
            });
            continue;
        };
        let result = frensense_engine::scan::scan_prepared(&vp, &config, &facts);
        let alerts = crate::extract::alerts(&result);
        push_case(report, &recorded, names, name.to_string(), claims, alerts);
    }
}

/// Human-readable verification report.
pub(super) fn print_report(report: &Report, strict: bool) {
    crate::output::outln!(
        "Verified {} case(s) against {} effective bundle fact(s): {} passed, {} failed",
        report.cases.len(),
        report.effective_facts,
        report.passed,
        report.failed
    );
    for failure in report.failures() {
        crate::output::outln!("  FAIL {failure}");
    }
    for d in &report.diagnostics {
        crate::output::outln!(
            "  {} {}: {}",
            if d.warning && !strict { "warn" } else { "fail" },
            d.code,
            d.message
        );
    }
    if report.ok() && !(strict && report.warnings() > 0) {
        crate::output::outln!("Bundle verified.");
    } else {
        crate::output::outln!("Bundle verification failed.");
    }
}

const USAGE: &str = "\
Usage: frensense-bundler verify <corpus_dir> <bundle.frc> [--strict]

Replays a built bundle through the consumer path: reloads the .frc, rebuilds
its tables, and re-scans every family positive/negative, held-out variant and
generated variant (renamed binding, other package).

  --strict   Treat diagnostics as failures too

Expectations live in <corpus_dir>/expected.json:
  {\"cases\": {\"<family>:positive\": \"alerts\", \"<family>:negative\": \"quiet\"}}
An expected outcome that no longer holds fails the run in either direction.";
pub fn cli(args: &[String]) -> i32 {
    let mut strict = false;
    let mut positionals: Vec<&str> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                crate::output::outln!("{USAGE}");
                return 0;
            }
            "--strict" => strict = true,
            other if other.starts_with('-') => {
                crate::output::errln!("Error: unknown flag: {other}");
                crate::output::errln!("{USAGE}");
                return 2;
            }
            other => positionals.push(other),
        }
    }
    if positionals.len() != 2 {
        crate::output::errln!("Error: verification needs a corpus and a bundle");
        crate::output::errln!("{USAGE}");
        return 2;
    }
    let corpus = PathBuf::from(positionals[0]);
    let bundle = PathBuf::from(positionals[1]);
    let options = Options {
        strict,
        expected: None,
    };
    match verify(&corpus, &bundle, &options) {
        Ok(report) => {
            print_report(&report, strict);
            if report.ok() && !(strict && report.warnings() > 0) {
                0
            } else {
                1
            }
        }
        Err(e) => {
            crate::output::errln!("Verification error: {e}");
            1
        }
    }
}
