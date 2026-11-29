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
    apply_language_entries, fact_table_from_entries_with, languages_for_exts, tables_from_exts,
    FactTable, Provenance,
};
use frensense_engine::analysis::taint::role::SinkRole;

use crate::extract::gate::PreparedFamily;
use crate::extract::{group_families, Family};
use crate::format::{load_bundle, LoadedBundle};

/// How a case is expected to behave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub warning: bool,
}

/// Verification options.
#[derive(Debug, Clone, Default)]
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
    for file in heldout_files(corpus) {
        let Some(name) = file.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_string();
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
        push_case(
            &mut report,
            &recorded,
            &mut names,
            name.to_string(),
            claims,
            alerts,
        );
    }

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

fn push_case(
    report: &mut Report,
    recorded: &BTreeMap<String, Expectation>,
    names: &mut Vec<String>,
    name: String,
    claims: Expectation,
    alerts: bool,
) {
    let observed = if alerts {
        Expectation::Alerts
    } else {
        Expectation::Quiet
    };
    names.push(name.clone());
    report.cases.push(Case {
        recorded: recorded.get(&name).copied(),
        name,
        claims,
        observed,
    });
}

/// A generated variant that must keep (or lose) the alert under a rewrite.
struct GeneratedVariant {
    name: &'static str,
    files: Vec<(String, String, String)>,
    claims: Expectation,
}

/// Rewrites of a positive that the learned fact must survive, and one it must
/// not follow.
///
/// Only rewrites that actually changed the source are emitted: a fixture with
/// no resolvable import binding gets no renamed variant rather than a case
/// that silently asserts nothing.
fn variants(f: &Family) -> Vec<GeneratedVariant> {
    let mut out = Vec::new();
    let Some((name, src, ext)) = f.positives.first() else {
        return out;
    };
    let Some(spec) = frensense_lang::spec_for_ext(ext) else {
        return out;
    };
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&spec.tree_sitter_language()).is_err() {
        return out;
    }
    let Some(tree) = parser.parse(src, None) else {
        return out;
    };
    let imports = spec.extract_imports(tree.root_node(), src);
    let Some(binding) = imports
        .iter()
        .map(|i| i.local_name.as_str())
        .find(|n| n.len() > 1)
    else {
        return out;
    };

    // Renamed binding: the fact follows the call, not the spelling.
    let renamed = rename_word(src, binding, &format!("{binding}_r"));
    if renamed != *src {
        out.push(GeneratedVariant {
            name: "renamed-vars",
            files: vec![(name.clone(), renamed, ext.clone())],
            claims: Expectation::Alerts,
        });
    }

    // Same call, another package: a package-scoped fact must not follow.
    if let Some(package) = imports
        .iter()
        .map(|i| i.package.as_str())
        .find(|p| !p.is_empty() && *p != binding)
    {
        let decoy = "decoy_pkg_xyz";
        let rewritten = src.replace(package, decoy);
        if rewritten != *src {
            out.push(GeneratedVariant {
                name: "other-package",
                files: vec![(name.clone(), rewritten, ext.clone())],
                claims: Expectation::Quiet,
            });
        }
    }
    out
}

/// Replace whole-word occurrences of `old` with `new`.
///
/// Word boundaries are the identifier rule the fixture needs (an import binding
/// is a whole identifier); substring replacement would corrupt nearby names and
/// turn a variant into a parse failure.
fn rename_word(src: &str, old: &str, new: &str) -> String {
    if old.is_empty() {
        return src.to_string();
    }
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(idx) = rest.find(old) {
        out.push_str(&rest[..idx]);
        let before_ok = match out.chars().next_back() {
            Some(c) => !is_ident_char(c),
            None => true,
        };
        let after = rest[idx + old.len()..].chars().next();
        let after_ok = match after {
            Some(c) => !is_ident_char(c),
            None => true,
        };
        if before_ok && after_ok {
            out.push_str(new);
        } else {
            out.push_str(&rest[idx..idx + old.len()]);
        }
        rest = &rest[idx + old.len()..];
    }
    out.push_str(rest);
    out
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Every `*_heldout_positive*` / `*_heldout_negative*` file under the corpus.
fn heldout_files(corpus: &Path) -> Vec<PathBuf> {
    let mut stack = vec![corpus.to_path_buf()];
    let mut out = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.contains("_heldout_positive") || name.contains("_heldout_negative") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Read `expected.json` (`{"cases": {"family:positive": "alerts", ...}}`).
///
/// A missing file is no expectations, not an error. A malformed one is: a
/// silently ignored expectation is a claim nobody verifies.
fn load_expected(path: &Path) -> Result<BTreeMap<String, Expectation>, String> {
    if !path.is_file() {
        return Ok(BTreeMap::new());
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = BTreeMap::new();
    let cases = parsed
        .get("cases")
        .and_then(|c| c.as_object())
        .ok_or_else(|| {
            format!(
                "{}: expected `{{\"cases\": {{ \"<case>\": \"alerts\"|\"quiet\" }}}}`",
                path.display()
            )
        })?;
    for (name, value) in cases {
        let Some(raw) = value.as_str() else {
            return Err(format!("{}: `{name}` must be a string", path.display()));
        };
        let Some(expectation) = Expectation::parse(raw) else {
            return Err(format!(
                "{}: `{name}` has unknown outcome `{raw}` (alerts, quiet)",
                path.display()
            ));
        };
        out.insert(name.clone(), expectation);
    }
    Ok(out)
}

/// The tables a consumer builds when it loads this bundle for a family's files.
fn consumer_tables(loaded: &LoadedBundle, f: &Family) -> (TaintConfig, FactTable) {
    let exts: Vec<&str> = f
        .positives
        .iter()
        .chain(f.negatives.iter())
        .map(|(_, _, ext)| ext.as_str())
        .collect();
    consumer_tables_for(loaded, &exts)
}

/// [`consumer_tables`] for an explicit extension set (held-out files are not
/// part of a family).
///
/// Mirrors the consumer's join exactly (`src/engine/project/bundle_scopes.rs`):
/// language-keyed entries, sanitizer class/slot scopes, sink roles, store-sink
/// base kinds, then the learned source patterns widened into the config. A
/// verification that skipped one of these would pass a bundle the CLI drops
/// half of.
fn consumer_tables_for(loaded: &LoadedBundle, exts: &[&str]) -> (TaintConfig, FactTable) {
    let (mut config, mut facts) = tables_from_exts(exts.iter().copied());
    let entries = loaded.effective_learned_facts();
    facts.merge(&fact_table_from_entries_with(&entries, Provenance::Learned));
    apply_language_entries(
        &mut config,
        &mut facts,
        &entries,
        &languages_for_exts(exts.iter().copied()),
    );
    for s in loaded.effective_sanitizer_scopes() {
        facts.qualify_sanitizer(s.call, s.package, s.classes, s.args);
    }
    facts.apply_sink_roles(loaded.sink_roles.iter().filter_map(|s| {
        SinkRole::from_tag(&s.role).map(|role| {
            (
                s.call.as_str(),
                s.package.as_deref(),
                role,
                s.label.as_deref(),
            )
        })
    }));
    facts.apply_sink_base_kinds(
        loaded
            .sink_base_kinds
            .iter()
            .map(|s| (s.call.as_str(), s.package.as_deref(), s.kinds.as_slice())),
    );
    for pattern in facts.source_patterns() {
        config.sources.insert(pattern.to_string());
    }
    (config, facts)
}

/// CLI entry point: `frensense-bundler verify <corpus> <bundle> [--strict]`.
///
/// Returns the process exit code, so both the bundler binary and the root
/// `frensense bundle verify` subcommand share one implementation.
pub fn cli(args: &[String]) -> i32 {
    let mut strict = false;
    let mut positionals: Vec<&str> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return 0;
            }
            "--strict" => strict = true,
            other if other.starts_with('-') => {
                eprintln!("Error: unknown flag: {other}");
                eprintln!("{USAGE}");
                return 2;
            }
            other => positionals.push(other),
        }
    }
    if positionals.len() != 2 {
        eprintln!("Error: verification needs a corpus and a bundle");
        eprintln!("{USAGE}");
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
            eprintln!("Verification error: {e}");
            1
        }
    }
}

/// Human-readable verification report.
pub(super) fn print_report(report: &Report, strict: bool) {
    println!(
        "Verified {} case(s) against {} effective bundle fact(s): {} passed, {} failed",
        report.cases.len(),
        report.effective_facts,
        report.passed,
        report.failed
    );
    for failure in report.failures() {
        println!("  FAIL {failure}");
    }
    for d in &report.diagnostics {
        println!(
            "  {} {}: {}",
            if d.warning && !strict { "warn" } else { "fail" },
            d.code,
            d.message
        );
    }
    if report.ok() && !(strict && report.warnings() > 0) {
        println!("Bundle verified.");
    } else {
        println!("Bundle verification failed.");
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// A package-scoped family: the sink only arms where `acme-db` is
    /// imported, which is what makes the decoy-package variant meaningful.
    fn corpus(dir: &TempDir) {
        std::fs::write(
            dir.path().join("q_positive.js"),
            "// [frensense]\n// cwe: CWE-89\n// class: inj.sql\n// package: acme-db\n\
             import acme_db from 'acme-db';\n\
             function h(req) {\n  const q = 'SELECT 1 WHERE a=' + req.query.a;\n  return acme_db.runQuery(q);\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("q_negative.js"),
            "import acme_db from 'acme-db';\n\
             function h(req) {\n  return acme_db.runQuery('SELECT 1 WHERE a=?', [req.query.a]);\n}\n",
        )
        .unwrap();
    }

    fn build(dir: &TempDir, bundle: &Path) {
        let (bytes, _) = crate::builder::build_facts_bundle(dir.path()).unwrap();
        std::fs::write(bundle, bytes).unwrap();
    }

    #[test]
    fn a_built_bundle_replays_its_own_corpus() {
        let dir = TempDir::new().unwrap();
        corpus(&dir);
        let bundle = dir.path().join("out.frc");
        build(&dir, &bundle);
        let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
        assert_eq!(report.failed, 0, "{:?}", report.failures());
        assert!(report.cases.iter().any(|c| c.name == "q:positive"));
        assert!(
            report
                .cases
                .iter()
                .any(|c| c.name.starts_with("q:variant:")),
            "generated variants must run: {:?}",
            report.cases.iter().map(|c| &c.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_recorded_expectation_that_starts_passing_fails() {
        let dir = TempDir::new().unwrap();
        corpus(&dir);
        let bundle = dir.path().join("out.frc");
        build(&dir, &bundle);
        std::fs::write(
            dir.path().join("expected.json"),
            r#"{"cases": {"q:positive": "quiet"}}"#,
        )
        .unwrap();
        let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
        assert_eq!(report.failed, 1, "{:?}", report.failures());
        assert!(
            report.failures()[0].contains("expected.json records `quiet`"),
            "{:?}",
            report.failures()
        );
    }

    #[test]
    fn a_bundle_that_does_not_contain_the_fact_does_not_verify() {
        let dir = TempDir::new().unwrap();
        corpus(&dir);
        // A bundle built from an empty corpus carries no facts, so the
        // family's positive stays silent while the corpus claims it alerts.
        let empty = TempDir::new().unwrap();
        let bundle = dir.path().join("empty.frc");
        build(&empty, &bundle);
        let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
        assert!(report.failed >= 1, "{:?}", report.failures());
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.code == "V002" || d.code == "V001"),
            "a non-separating family must be diagnosed: {:?}",
            report.diagnostics
        );
    }

    #[test]
    fn a_malformed_expectation_file_is_an_error() {
        let dir = TempDir::new().unwrap();
        corpus(&dir);
        let bundle = dir.path().join("out.frc");
        build(&dir, &bundle);
        std::fs::write(dir.path().join("expected.json"), "not json").unwrap();
        assert!(verify(dir.path(), &bundle, &Options::default()).is_err());
    }

    #[test]
    fn renaming_the_binding_keeps_the_fact_but_the_decoy_package_does_not() {
        let dir = TempDir::new().unwrap();
        corpus(&dir);
        let bundle = dir.path().join("out.frc");
        build(&dir, &bundle);
        let report = verify(dir.path(), &bundle, &Options::default()).unwrap();
        let renamed = report
            .cases
            .iter()
            .find(|c| c.name.ends_with(":variant:renamed-vars"));
        let other = report
            .cases
            .iter()
            .find(|c| c.name.ends_with(":variant:other-package"));
        assert!(
            renamed.is_some_and(|c| c.observed == Expectation::Alerts),
            "a renamed binding must still alert: {:?}",
            report.cases
        );
        assert!(
            match other {
                Some(c) => c.observed == Expectation::Quiet,
                None => true,
            },
            "the same call on a decoy package must stay quiet: {:?}",
            report.cases
        );
    }
}
