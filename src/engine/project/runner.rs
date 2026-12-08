// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The scan runner: collect files → `data_flow::scan` → advisories.
//!
//! This is the whole consumer pipeline. Advisory text renders from the
//! lang rule registry or, for flows, from the flow itself (source access
//! path, sink name, exact sink line/column); fact-authored prose wins over
//! both, and a bundle pattern whose `rules` match the finding overlays
//! severity, impact, and tags (plus observation on the checker path).

use super::Engine;
use super::angular_scope;
use crate::engine::files::{UnsupportedSourceFile, collect_files_with};
use crate::{Advisory, Result, Severity};
use std::path::Path;

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::{
    FactTable, Provenance, apply_language_entries, fact_table_from_entries,
    fact_table_from_entries_with, languages_for_exts, tables_from_exts,
};
use frensense_engine::scan;
use frensense_engine::scan::LocatedFinding;

impl Engine {
    /// Scan a directory tree or a single file. Returns advisories.
    ///
    /// # Errors
    /// Returns an error if the path does not exist or a bundle cannot be
    /// loaded.
    pub fn run(&mut self, root: &Path) -> Result<Vec<Advisory>> {
        self.run_observed(root, &mut crate::cli::NoopObserver)
    }

    /// Scan a directory tree or a single file, reporting progress to
    /// `observer`.
    ///
    /// The engine has no progress API: this runner drives
    /// [`frensense_engine::scan::ProgramBuilder`] one file at a time and
    /// forwards each [`frensense_engine::scan::FileReport`] as a progress
    /// step. A frontend with no UI passes [`crate::cli::NoopObserver`] via
    /// [`run`](Self::run).
    ///
    /// # Errors
    /// Returns an error if the path does not exist or a bundle cannot be
    /// loaded.
    pub fn run_observed(
        &mut self,
        root: &Path,
        observer: &mut dyn crate::cli::ScanObserver,
    ) -> Result<Vec<Advisory>> {
        // A reusable Engine may serve multiple scans (MCP/LSP); each `run`
        // contributes fresh telemetry, so clear its previous totals first.
        self.telemetry = frensense_engine::telemetry::ScanTelemetry::default();
        self.coverage = crate::policy::Coverage::default();
        self.analysis_incomplete.clear();
        self.hidden_by_tier.clear();
        self.explain_records.clear();
        self.knowledge_gaps.clear();
        self.skipped_unsupported.clear();

        let collected =
            collect_files_with(root, self.language_filter.as_ref(), &self.collect_options);
        self.excluded = collected.excluded;
        let paths = collected.files.supported;
        let mut skipped_unsupported: Vec<UnsupportedSourceFile> = collected.files.unsupported;

        // Track unsupported explicit inputs and read failures instead of
        // letting either surface as a successful empty scan. Directory walks
        // already filter unsupported files; an empty result is one absent or
        // unsupported input. A single unsupported file remains in `paths` and
        // is counted once by the extension check below.
        let mut unsupported = usize::from(paths.is_empty());
        let mut read_failures = Vec::new();
        let mut files: Vec<(String, String, String)> = Vec::new();
        let mut id_by_path: rustc_hash::FxHashMap<String, usize> = rustc_hash::FxHashMap::default();
        for (seq, p) in paths.iter().enumerate() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_lowercase)
                .unwrap_or_default();
            if frensense_lang::spec_for_path(p).is_none() {
                if root.is_file() {
                    unsupported += 1;
                }
                continue;
            }
            let content = match std::fs::read_to_string(p) {
                Ok(content) => content,
                Err(error) => {
                    read_failures.push((p.to_string_lossy().into_owned(), error.to_string()));
                    continue;
                }
            };
            id_by_path.insert(p.to_string_lossy().into_owned(), seq);
            files.push((p.to_string_lossy().into_owned(), content, ext));
        }

        // Consumer bundle (if any): loaded once; its advisory patterns are
        // indexed by the finding identities they apply to
        // (`BundlePattern::rules`) and its learned facts are installed per
        // language group below.
        let mut bundle_advisories: rustc_hash::FxHashMap<
            String,
            frensense_bundler::format::BundlePattern,
        > = rustc_hash::FxHashMap::default();
        let mut loaded_bundle = None;
        if let Some(bundle_bytes) = self.load_bundle_bytes(root)? {
            match frensense_bundler::format::load_bundle(bundle_bytes) {
                Ok(loaded) => {
                    for pattern in &loaded.patterns {
                        for rule in &pattern.rules {
                            bundle_advisories
                                .entry(rule.clone())
                                .or_insert_with(|| pattern.clone());
                        }
                    }
                    if let Some(notice) = loaded.withheld_sanitizers_notice() {
                        // stderr, not tracing: tracing is off unless the user
                        // opts in, and this is the one message that explains
                        // why a bundle's false-positive fixes stopped working.
                        // stdout stays clean for JSON/SARIF consumers.
                        eprintln!("note: {notice}");
                    }
                    loaded_bundle = Some(loaded);
                }
                Err(e) => {
                    tracing::warn!("failed to load corpus bundle: {e}");
                }
            }
        }

        // One scan per language family. Sink, source and sanitizer
        // vocabularies are keyed by bare names (`create`, `run`, `context`),
        // so merging every language's tables into one config made Rust's
        // `File::create` a sink for every TypeScript `.create(...)` and a JS
        // parameter named `context` a source in Go. Flows never cross a
        // language boundary in the IR (there is no FFI model), so
        // partitioning loses nothing. JavaScript and TypeScript share one
        // family because they import each other.
        let mut groups: std::collections::BTreeMap<&'static str, Vec<(String, String, String)>> =
            std::collections::BTreeMap::new();
        for f in &files {
            if let Some(spec) = frensense_lang::spec_for_path(std::path::Path::new(&f.0)) {
                let family = match spec.name() {
                    "javascript" | "typescript" | "vue" | "svelte" | "astro" | "angular" => {
                        "javascript"
                    }
                    other => other,
                };
                groups.entry(family).or_default().push(f.clone());
            }
        }
        let pack_entries = frensense_bundler::format::default_pack()
            .learned_facts
            .as_slice();
        // Advisory CWE per rule name: what classifies a bundle-learned sink.
        let mut cwe_by_rule: rustc_hash::FxHashMap<String, String> =
            rustc_hash::FxHashMap::default();
        let patterns: &[frensense_bundler::format::BundlePattern] = loaded_bundle
            .as_ref()
            .map(|b| b.patterns.as_slice())
            .unwrap_or(&[]);
        for pattern in patterns {
            if let Some(cwe) = &pattern.cwe {
                for rule in &pattern.rules {
                    cwe_by_rule
                        .entry(rule.clone())
                        .or_insert_with(|| cwe.clone());
                }
            }
        }
        let total_files = files.len();
        let read_failures_count = read_failures.len();
        let mut global_completed = 0usize;
        observer.progress(
            "Collecting",
            0,
            total_files.max(paths.len()),
            None,
            read_failures_count,
        );
        let mut result = scan::ScanResult::default();
        // The cross-runtime route join needs the whole project, and a project
        // is scanned as one part per language group. Each part brings its own
        // evidence; the join runs once, after every part is in.
        let mut http_boundary = frensense_engine::checks::http_boundary::Evidence::default();
        let observer = std::sync::Mutex::new(observer);
        let graph = &angular_scope::graph(&files);
        for group in groups.values() {
            // Built-in config + fact table from the language spec present.
            let (mut config, mut facts) = build_spec_tables(group);
            // Default pack (D1/5.2): spec knowledge re-shipped as an
            // embedded .frc, merged with Spec provenance between the spec
            // seed and the consumer bundle so bundle facts still win.
            facts.merge(&fact_table_from_entries_with(
                pack_entries,
                Provenance::Spec,
            ));
            let scanned_langs = languages_for_exts(group.iter().map(|(_, _, ext)| ext.as_str()));
            apply_language_entries(&mut config, &mut facts, pack_entries, &scanned_langs);
            super::bundle_scopes::apply_pack(&mut facts, frensense_bundler::format::default_pack());
            if let Some(loaded) = &loaded_bundle {
                // The trust tier filters here, once, for every consumer: a
                // custom bundle may not ship sanitizers and a community one
                // only class- and name-scoped sanitizers.
                let permitted = loaded.effective_learned_facts();
                apply_language_entries(&mut config, &mut facts, &permitted, &scanned_langs);
                facts.merge(&fact_table_from_entries(&permitted));
                // Scopes ride beside the facts in the payload; the installed
                // fact keeps the engine's shape.
                super::bundle_scopes::apply(&mut facts, &mut config, loaded);
            }
            facts.max_complexity = self.max_complexity;
            let group_offset = global_completed;
            let group_total = total_files.max(paths.len());
            let observer = &observer;
            let mut part = std::thread::scope(|scope| {
                let failed_files: Vec<String> = group.iter().map(|f| f.0.clone()).collect();
                let failed_result = |message: String| {
                    tracing::warn!("{message}");
                    let mut failed = scan::ScanResult {
                        errors: vec![message.clone()],
                        ..scan::ScanResult::default()
                    };
                    failed.telemetry.errors.push(message);
                    failed.telemetry.input.submitted = failed_files.len();
                    failed.telemetry.input.failed = failed_files.len();
                    failed.telemetry.input.failed_files = failed_files.clone();
                    failed
                };
                match std::thread::Builder::new()
                    .name("frensense-scanner-group".into())
                    .stack_size(32 * 1024 * 1024)
                    .spawn_scoped(scope, move || {
                        // Progress is the loop counter; the engine exposes per-file lowering.
                        let started = std::time::Instant::now();
                        let mut builder = scan::ProgramBuilder::new();
                        let mut errors = read_failures_count;
                        for (idx, file) in group.iter().enumerate() {
                            if let Ok(mut sink) = observer.lock() {
                                sink.progress(
                                    "Lowering",
                                    group_offset + idx,
                                    group_total,
                                    Some(file.0.as_str()),
                                    errors,
                                );
                            }
                            let report = angular_scope::add_file(&mut builder, file, &facts, graph);
                            if report.error.is_some() {
                                errors += 1;
                            }
                        }
                        if let Ok(mut sink) = observer.lock() {
                            sink.progress(
                                "Lowering",
                                group_offset + group.len(),
                                group_total,
                                None,
                                errors,
                            );
                            sink.progress(
                                "Analyzing",
                                group_offset + group.len(),
                                group_total,
                                None,
                                errors,
                            );
                        }
                        let mut part = scan::scan_prepared(&builder.finish(), &config, &facts);
                        part.telemetry
                            .phases
                            .push(frensense_engine::telemetry::PhaseTiming {
                                phase: "total".into(),
                                ms: std::time::Instant::now()
                                    .duration_since(started)
                                    .as_millis(),
                            });
                        part
                    }) {
                    Ok(handle) => match handle.join() {
                        Ok(result) => result,
                        Err(_) => failed_result("scanner worker thread panicked".into()),
                    },
                    Err(error) => failed_result(format!("failed to spawn scanner worker: {error}")),
                }
            });
            global_completed += group.len();
            // Classify bundle-learned sinks from the advisory pattern that
            // names them. A `.frc` ships a CWE per pattern and nothing else
            // about the class, so this is the class a consumer can honour
            // without changing the bundle format - and the bundler's replay
            // gate classifies identically before deciding a fact separates.
            if !cwe_by_rule.is_empty() {
                for f in &mut part.findings {
                    if let Some(cwe) = cwe_by_rule.get(&f.sink) {
                        f.classify_from_cwe(cwe);
                    }
                }
                // Advisories are built from `located`, the pre-dedup findings
                // with their file/line context, so classify that list too.
                for loc in &mut part.located {
                    if let Some(cwe) = cwe_by_rule.get(&loc.finding.sink) {
                        loc.finding.classify_from_cwe(cwe);
                    }
                }
            }
            // A policy's reporting tier and lifecycle ride in the bundle's
            // `policy_meta` table (v8+), not in the engine's `PolicyFact`: the
            // runner stamps the tier the consumer's advisory path reads.
            if let Some(loaded) = &loaded_bundle {
                for c in &mut part.checker {
                    if let Some(tier) = loaded.policy_tier(&c.rule) {
                        c.params.push(("policy_tier", tier.to_string()));
                    }
                }
                for loc in &mut part.located_checker {
                    if let Some(tier) = loaded.policy_tier(&loc.finding.rule) {
                        loc.finding.params.push(("policy_tier", tier.to_string()));
                    }
                }
            }
            result.findings.extend(part.findings);
            result.located.extend(part.located);
            http_boundary.merge(std::mem::take(&mut part.http_boundary));
            result.located_checker.extend(part.located_checker);
            result.checker.extend(part.checker);
            result.telemetry.merge(part.telemetry);
            // Functions whose per-function budget expired: carried out of
            // the aggregate immediately so `Engine::take_incomplete` can
            // report them as `analysis_incomplete` instead of the scan
            // silently presenting degraded results as full ones.
            self.analysis_incomplete
                .append(&mut part.analysis_incomplete);
        }
        // A client call in one language group against a route registered in
        // another: the one check whose input is the whole project.
        result
            .located_checker
            .extend(frensense_engine::checks::http_boundary::join(
                &http_boundary,
            ));
        result.http_boundary = http_boundary.clone();
        // Successfully read files were already counted by each language
        // group's scan. Add only supported paths that failed before grouping.
        result.telemetry.input.submitted += read_failures.len();
        result.telemetry.input.failed += read_failures.len();
        for (file, error) in read_failures {
            result.telemetry.input.failed_files.push(file.clone());
            result
                .telemetry
                .errors
                .push(format!("failed to read {file}: {error}"));
        }
        result.telemetry.input.unsupported += unsupported;
        // Only record as an engine error when no supported files could be scanned at all.
        // In a polyglot tree where supported files were scanned, unsupported files are
        // tracked as a coverage denominator (Coverage.files_unsupported) rather than
        // demoting healthy scans to Partial.
        if unsupported > 0 && result.telemetry.input.scanned == 0 {
            result.telemetry.errors.push(format!(
                "{unsupported} unsupported or absent source input(s)"
            ));
        }
        // Source files whose language has no spec are not findings and do not
        // degrade the analysis of the files that *were* scanned, but they are
        // a coverage gap the report must name: a 1-of-5-file scan that prints
        // "Clean" without this list is unfalsifiable.
        skipped_unsupported.sort();
        skipped_unsupported.dedup();
        self.skipped_unsupported = skipped_unsupported;
        if result.telemetry.input.submitted == 0 && result.telemetry.input.unsupported == 0 {
            result.telemetry.errors.push(
                "no supported source files were selected (inputs may be ignored or filtered)"
                    .into(),
            );
        }
        result
            .errors
            .extend(result.telemetry.errors.iter().cloned());
        result.telemetry.finalize();
        self.telemetry = result.telemetry.clone();
        // What the scan actually covered, derived from the findings every
        // verdict produced plus the input accounting. `id_by_path` names
        // every file that was read and submitted for lowering, so the
        // difference against the files that yielded a finding is the set
        // where the engine had nothing to inspect - the coverage gap a
        // "Clean" verdict used to hide. Source files in a language with no
        // spec never reach the engine, so the runner adds them to the
        // denominator itself.
        let considered: Vec<String> = id_by_path.keys().cloned().collect();
        // Files the walk found but cannot analyze: source files in a language
        // with no spec, plus an explicit input that is not a supported source
        // file at all (`.txt`, or a path that does not exist). The second has
        // no entry in the skipped list, so it is counted from the input
        // accounting; without it a 0-of-1 scan would claim 0 files found.
        let absent_input =
            usize::from(self.skipped_unsupported.is_empty() && unsupported > 0 && root.is_file());
        let files_unsupported = self.skipped_unsupported.len() + absent_input;
        self.coverage = crate::policy::Coverage::from_scan(&result, &considered, files_unsupported)
            .with_excluded(&self.excluded);
        for err in &result.errors {
            tracing::warn!("scan error: {err}");
        }

        let mut advisories = Vec::new();
        // Non-dataflow policy findings (weak crypto, insecure config):
        // these are assertions about API/constant choices, no taint path
        // exists, so they bypass the flow machinery entirely.
        // A located finding whose file was never submitted has no file id to
        // report under. It is counted below, never dropped silently.
        let mut unlocated = 0usize;
        for lc in &result.located_checker {
            let (c, path, line, col) = (&lc.finding, &lc.file, lc.line, lc.column);
            let Some(&seq) = id_by_path.get(path) else {
                unlocated += 1;
                continue;
            };
            advisories.push(
                advisory_from_checker(
                    c,
                    path,
                    line,
                    col,
                    crate::engine::project::Engine::next_file_id(seq),
                    &bundle_advisories,
                )
                .with_end_line(lc.end_line),
            );
        }
        // Dedup gate, two layers:
        //
        // 1. Exact gate, the same (file, line, sink, source) emitted for
        //    several sink arguments collapses to one finding.
        // 2. Shape gate, SSA variants of one flow (same path shape: same
        //    functions, same hops, same field names, different SSA numbering)
        //    collapse to the variant with the most steps (the richest
        //    path). Grouping includes the sink location so the same helper
        //    called from two different sites still reports both.
        let mut exact: std::collections::HashSet<(&str, u32, &str, &str)> =
            std::collections::HashSet::new();
        let mut candidates: Vec<&_> = Vec::new();
        let mut exact_duplicates = 0usize;
        let mut not_reportable = 0usize;
        for loc in &result.located {
            let f = &loc.finding;
            if !crate::policy::reports_finding(f) {
                // Only count as suppressed/not-reportable if this was an actual vulnerable
                // finding dropped by generic card or missing alert. Clean and Sanitized
                // arguments are confirmed safe verdicts, not findings dropped at the gate.
                if f.verdict
                    == frensense_engine::analysis::taint::engine::BackwardVerdict::Vulnerable
                {
                    not_reportable += 1;
                }
                // Independent of --explain: a silent argument that reached a
                // call the engine has no fact for is a knowledge gap, and a
                // complete scan names them in its summary.
                self.knowledge_gaps
                    .extend(frensense_engine::scan::knowledge_gaps(&loc.cut_sites));
                // --explain: record every silent sink argument so users can
                // see where the engine looked and stayed quiet (why).
                if self.explain
                    && let Some(rec) = crate::explain::explain_silent(loc)
                {
                    self.explain_records.push(rec);
                } else if self.show_suppressed
                    && let Some(rec) = crate::explain::explain_suppressed(loc)
                {
                    self.explain_records.push(rec);
                }
                continue;
            }
            let key = (
                loc.file.as_str(),
                loc.line,
                f.sink.as_str(),
                f.source_desc.as_deref().unwrap_or_default(),
            );
            if !exact.insert(key) {
                exact_duplicates += 1;
                continue;
            }
            candidates.push(loc);
        }
        // Shape gate: keep the richest path per (shape, sink location).
        let kept = dedup_keep_richest(&candidates);
        let shape_duplicates = candidates.len().saturating_sub(kept.len());
        for i in kept {
            let loc = candidates[i];
            let Some(&seq) = id_by_path.get(&loc.file) else {
                unlocated += 1;
                continue;
            };
            advisories.push(advisory_from_finding(
                &loc.finding,
                &loc.file,
                loc.line,
                loc.column,
                crate::engine::project::Engine::next_file_id(seq),
                &bundle_advisories,
                self.show_flows,
            ));
        }

        let (surviving, hidden, below_confidence, below_severity) =
            crate::policy::apply_with_profile_and_hygiene_counted(
                advisories,
                self.min_confidence,
                self.severity_filter,
                self.profile,
                self.enable_hygiene,
            );
        // User rule control, applied after the reporting floor so it can
        // drop one noisy rule without dropping the bundle (or the scan).
        let mut surviving = surviving;
        let before_rules = surviving.len();
        surviving.retain(|a| {
            let id = a.rule_id();
            if self.disabled_rules.contains(&id) {
                return false;
            }
            self.only_rules
                .as_ref()
                .is_none_or(|only| only.contains(&id))
        });
        let rule_filtered = before_rules.saturating_sub(surviving.len());
        if rule_filtered > 0 {
            result
                .telemetry
                .suppressed
                .push(frensense_engine::telemetry::SuppressionCount {
                    reason: "rule-disabled".into(),
                    count: rule_filtered,
                });
        }
        for (tier, count) in hidden {
            *self.hidden_by_tier.entry(tier).or_insert(0) += count;
            result
                .telemetry
                .suppressed
                .push(frensense_engine::telemetry::SuppressionCount {
                    reason: format!("below-tier:{}", tier.as_str()),
                    count,
                });
        }
        // Findings that did not pass the reportability gate are counted too,
        // including unknown verdicts and generic cards, even without --explain.
        if not_reportable > 0 {
            result
                .telemetry
                .suppressed
                .push(frensense_engine::telemetry::SuppressionCount {
                    reason: "not-reportable".into(),
                    count: not_reportable,
                });
        }
        if unlocated > 0 {
            result
                .telemetry
                .suppressed
                .push(frensense_engine::telemetry::SuppressionCount {
                    reason: frensense_engine::telemetry::UNLOCATED_FINDING.into(),
                    count: unlocated,
                });
        }
        if exact_duplicates > 0 {
            result
                .telemetry
                .suppressed
                .push(frensense_engine::telemetry::SuppressionCount {
                    reason: "exact-duplicate".into(),
                    count: exact_duplicates,
                });
        }
        if shape_duplicates > 0 {
            result
                .telemetry
                .suppressed
                .push(frensense_engine::telemetry::SuppressionCount {
                    reason: "shape-duplicate".into(),
                    count: shape_duplicates,
                });
        }
        if below_confidence > 0 {
            result
                .telemetry
                .suppressed
                .push(frensense_engine::telemetry::SuppressionCount {
                    reason: "below-confidence".into(),
                    count: below_confidence,
                });
        }
        if below_severity > 0 {
            result
                .telemetry
                .suppressed
                .push(frensense_engine::telemetry::SuppressionCount {
                    reason: "below-severity".into(),
                    count: below_severity,
                });
        }
        result.telemetry.finalize();
        self.telemetry = result.telemetry.clone();
        Ok(surviving)
    }

    fn load_bundle_bytes(&self, root: &Path) -> Result<Option<&'static [u8]>> {
        if let Some(static_bytes) = self.corpus_bundle {
            return Ok(Some(static_bytes));
        }
        if let Some(ref path) = self.corpus_bundle_path {
            let bytes = std::fs::read(path).map_err(crate::FrensenseError::Io)?;
            let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
            return Ok(Some(leaked));
        }
        let default_path = root.join("frensense-corpus.frc");
        if default_path.exists() {
            let bytes = std::fs::read(&default_path).map_err(crate::FrensenseError::Io)?;
            let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
            return Ok(Some(leaked));
        }
        Ok(None)
    }
}

/// Build the merged `TaintConfig` and `FactTable` from the language specs of
/// the files being scanned.
///
/// Delegates to [`tables_from_exts`], the shared assembly the fact bundler
/// also uses, so the harness can never learn under tables the CLI would not
/// scan with (harness/CLI parity).
fn build_spec_tables(files: &[(String, String, String)]) -> (TaintConfig, FactTable) {
    tables_from_exts(files.iter().map(|(_, _, ext)| ext.as_str()))
}

/// Overlay a matched bundle pattern's advisory on a finding's advisory:
/// declared severity, impact, improvement, and cwe/cvss/owasp tags
/// override the registry. Observation is handled by the caller - only the
/// checker path lets pattern prose replace the template; a flow's
/// observation is the finding's own description and stays.
fn apply_bundle_pattern(
    advisory: &mut Advisory,
    pattern: &frensense_bundler::format::BundlePattern,
) {
    if let Some(raw) = pattern.severity.as_deref()
        && !raw.trim().is_empty()
    {
        match frensense_lang::severity::Severity::parse_label(raw) {
            Some(tier) => advisory.severity = tier,
            // A bundle's metadata is lint-checked when it is compiled, so an
            // unparseable label here is a producer/consumer-version bug. Say
            // so and keep the finding's existing tier instead of silently
            // inventing one.
            None => tracing::warn!(
                pattern = %pattern.id,
                severity = raw,
                "bundle pattern severity is not a recognised label; keeping the finding's severity"
            ),
        }
    }
    if let Some(impact) = &pattern.impact {
        advisory.impact = impact.clone();
    }
    if let Some(improvement) = &pattern.improvement {
        advisory.improvement = improvement.clone();
    }
    if let Some(cwe) = &pattern.cwe {
        advisory.tags.push(cwe.clone());
    }
    if let Some(cvss) = pattern.cvss {
        advisory.tags.push(format!("CVSS:{cvss}"));
    }
    if let Some(owasp) = &pattern.owasp {
        advisory.tags.push(owasp.clone());
    }
}

/// Strip internal corpus names, family identifiers, and training provenance
/// from finding messages so corpus details remain hidden from end users.
pub(crate) fn sanitize_corpus_provenance(s: &str) -> String {
    let mut clean = s.to_string();
    while let Some(idx) = clean.find("(learned from family ") {
        if let Some(end) = clean[idx..].find(')') {
            clean.replace_range(idx..idx + end + 1, "");
        } else {
            break;
        }
    }
    while let Some(idx) = clean.find("(learned from ") {
        if let Some(end) = clean[idx..].find(')') {
            clean.replace_range(idx..idx + end + 1, "");
        } else {
            break;
        }
    }
    clean = clean.replace("Corpus-verified policy violation:", "Policy violation:");
    clean = clean.replace("Corpus-verified ", "");
    clean.trim().to_string()
}

/// Resolve a checker finding's fact-authored severity onto the reporting
/// ladder, falling back to the rule registry's level when the driving fact
/// declared none.
///
/// An unparseable non-empty label is a producer bug (a hand-written bundle or
/// a stale fact): keep the registry level and warn, never silently pick a
/// tier. The fact's level outranks the registry's because the fact is what
/// concluded the finding; a bundle pattern overlays both (see
/// [`apply_bundle_pattern`]).
fn fact_severity(
    finding: &frensense_engine::checks::CheckerFinding,
    registry: Severity,
) -> Severity {
    let raw = finding.severity.trim();
    if raw.is_empty() {
        return registry;
    }
    match frensense_lang::severity::Severity::parse_label(raw) {
        Some(tier) => tier,
        None => {
            tracing::warn!(
                rule = %finding.rule,
                severity = raw,
                "checker finding severity is not a recognised label; keeping the rule registry's severity"
            );
            registry
        }
    }
}

/// Build the compiler-style advisory for one non-dataflow policy finding.
fn advisory_from_checker(
    c: &frensense_engine::checks::CheckerFinding,
    file: &str,
    line: u32,
    column: u32,
    file_id: crate::FileId,
    bundle_advisories: &rustc_hash::FxHashMap<String, frensense_bundler::format::BundlePattern>,
) -> Advisory {
    let path = Path::new(file);
    // Severity, title, and message templates are declared per-language in
    // frensense-lang (`LanguageSpec::known_rule_registry`); rules no
    // language declares fall back to the generic policy shape. Spec checks
    // emit an empty `message` plus structured `params` - the observation
    // body then renders from the lang template; bundle/policy findings
    // carry their own prose in `message` and win over the template, and a
    // bundle pattern whose `rules` contain this finding's rule overlays
    // registry severity/impact/tags (and the observation when no fact
    // prose exists).
    let (registry_severity, title, impact, improvement, tag, observation) =
        frensense_lang::severity::checker_advisory(
            frensense_lang::spec_for_path(path),
            &c.rule,
            &c.function,
            file,
            line,
            &c.params,
        );
    // Severity precedence: rule registry < fact-authored level < bundle
    // pattern. The fact's level must win over the registry - a learned rule
    // or an authored policy says how bad *this* conclusion is, while the
    // registry only describes the built-in rule id it happens to share.
    let severity = fact_severity(c, registry_severity);
    let pattern = bundle_advisories.get(&c.rule);
    // Prose precedence: pattern-authored observation > fact message > lang template.
    // If the fact message was a generic policy fallback ("Policy violation: `call`"),
    // prefer the specific pattern observation when available.
    let observation = if !c.message.is_empty() {
        let clean = sanitize_corpus_provenance(&c.message);
        if (clean.starts_with("Policy violation: `") || clean.starts_with("Policy violation:"))
            && pattern.and_then(|p| p.observation.as_ref()).is_some()
        {
            pattern
                .and_then(|p| p.observation.as_ref())
                .map(|o| sanitize_corpus_provenance(o))
                .unwrap_or(clean)
        } else {
            clean
        }
    } else if let Some(p) = pattern
        && let Some(o) = &p.observation
    {
        sanitize_corpus_provenance(o)
    } else {
        sanitize_corpus_provenance(&observation)
    };
    // A policy fact may declare its tier (community/custom bundles are
    // capped at Hygiene at load time). Empty tier falls back to the rule
    // registry, the pre-tier behaviour.
    let tier = c
        .params
        .iter()
        .find(|(k, _)| *k == "policy_tier")
        .and_then(|(_, v)| frensense_lang::RuleTier::parse(v))
        .unwrap_or_else(|| frensense_lang::severity::checker_rule_tier(&c.rule));
    let mut advisory = Advisory::bare(title, severity, file_id, path, observation)
        .with_tier(tier)
        .with_confidence(1.0)
        .with_line(line)
        .with_column(column)
        .with_content(c.function.clone())
        .with_enclosing_symbol(c.function.clone())
        .with_impact(impact)
        .with_improvement(improvement)
        .with_tags(["checker", &c.rule, tag]);
    if let Some(p) = pattern {
        apply_bundle_pattern(&mut advisory, p);
    }
    // Built-in classification tag: the rule registry's CWE, unless the
    // bundle overlay already stamped one (corpus-authored id wins).
    let card = frensense_lang::rule_card::checker_card(&c.rule);
    if !advisory.tags.iter().any(|t| t.starts_with("CWE-"))
        && let Some(card) = card
    {
        advisory
            .tags
            .extend(card.cwe.iter().map(|w| (*w).to_string()));
    }
    // Rules with a card but no language-registry entry fall back to the
    // generic "Policy violation: <id>" prose; the card replaces it with
    // the class name and class-specific advice.
    if let Some(card) = card
        && advisory.title.starts_with("Policy violation:")
    {
        advisory.title = card.title.to_string();
        advisory.impact = card.why.to_string();
        advisory.improvement = card.fix.to_string();
    }
    advisory.rule_id = match card {
        Some(card) => card.id.to_string(),
        None => format!(
            "policy.{}",
            c.rule.trim_start_matches("policy_").replace('_', "-")
        ),
    };
    advisory.requires_human = false;
    advisory.fingerprint = stable_fingerprint(&[file, &c.rule, &c.function]);
    advisory
}

/// Build the compiler-style advisory for one vulnerable flow.
fn advisory_from_finding(
    f: &frensense_engine::analysis::taint::engine::SinkFinding,
    file: &str,
    line: u32,
    column: u32,
    file_id: crate::FileId,
    bundle_advisories: &rustc_hash::FxHashMap<String, frensense_bundler::format::BundlePattern>,
    show_flows: bool,
) -> Advisory {
    let src = f.source_desc.as_deref().unwrap_or("user input");
    let path = Path::new(file);
    // Role-first ranking lives in frensense-lang's cross-cutting taint
    // policy: what the sink DOES with the data decides the default level;
    // the shape class (Idor) can only lower it further.
    let class_tag = f.role.tag();
    let class = match f.finding_class {
        frensense_engine::analysis::taint::engine::FindingClass::Idor => {
            frensense_lang::severity::TaintClass::Idor
        }
        frensense_engine::analysis::taint::engine::FindingClass::Injection => {
            frensense_lang::severity::TaintClass::Injection
        }
    };
    let (severity, _generic_title) = frensense_lang::severity::taint_advisory(
        class,
        f.role.default_level(),
        class_tag,
        &f.sink,
        src,
    );
    let card = frensense_lang::rule_card::taint_card(
        f.label.as_deref(),
        f.role,
        matches!(class, frensense_lang::severity::TaintClass::Idor),
    );
    let title = format!("{}: `{src}` reaches `{}`", card.title, f.sink);
    // Human-facing path: compacted (adjacent def/use duplicates collapsed,
    // bare SSA hops merged) so the rendered flow is readable; the raw path
    // still feeds shape-based dedup above. Always materialized: those steps
    // are the flow-path default (WI-54), carried in the JSON/SARIF finding
    // (`taint_steps` / SARIF `codeFlows`) so agents act on the trace. The
    // TEXT observation embeds the path only under `--show-flows`, keeping
    // the text report terse.
    let rendered_path = f.path.compacted();
    let flow_summary = crate::explain::flow_summary(src, &f.sink, f.arg_slot);
    let observation = if show_flows {
        let flow = crate::reporter::render_taint_path(&rendered_path);
        format!("{flow_summary}\nTaint path:\n{}", flow.trim_end())
    } else {
        flow_summary
    };
    let mut advisory = Advisory::bare(title, severity, file_id, path, observation)
        .with_confidence(1.0)
        .with_line(line)
        .with_column(column)
        .with_content(f.function.clone())
        .with_enclosing_symbol(f.function.clone())
        .with_impact(card.why)
        .with_improvement(card.fix)
        .with_rule_id(card.id)
        .with_tags(["taint", class_tag]);
    if let Some(lbl) = f.label.as_deref() {
        advisory.tags.push(lbl.to_string());
    }
    // A learned sink's family pattern joins on the sink name; the flow
    // observation stays (it is the finding's own description).
    if let Some(pattern) = bundle_advisories.get(&f.sink) {
        apply_bundle_pattern(&mut advisory, pattern);
    }
    // Built-in classification: the rule card's CWEs, unless the bundle
    // overlay already stamped one (corpus-authored id wins).
    if !advisory.tags.iter().any(|t| t.starts_with("CWE-")) {
        advisory
            .tags
            .extend(card.cwe.iter().map(|w| (*w).to_string()));
    }
    advisory.requires_human = false;
    // Taint path steps (source→sink) for SARIF codeFlows / rich clients,
    // from the same compacted path the text observation may embed (WI-54:
    // default-on in JSON/SARIF; agents act on the trace).
    advisory.taint_steps = {
        rendered_path
            .steps
            .iter()
            .zip(rendered_path.spans.iter())
            .map(|(step, span)| {
                (
                    crate::reporter::describe_step(step, span.as_ref()),
                    span.as_ref()
                        .map(|(file, (start, _))| (file.clone(), *start)),
                )
            })
            .collect()
    };
    advisory.fingerprint = stable_fingerprint(&[file, f.sink.as_str(), f.function.as_str(), src]);
    advisory
}

/// Stable finding ID: an FNV-1a hash over the finding's semantic
/// coordinates (file, rule/sink, enclosing function, source). Deliberately
/// EXCLUDES line/column so the ID survives line shifts - adding 10 lines
/// above a finding must not make it look new to baselines and diff gates.
/// What re-identifies a finding as "the same bug": the same dangerous API
/// or rule, in the same function, in the same file. Edit the function
/// itself (rename, remove the call) and the ID legitimately changes -
/// that IS a different code state.
///
/// FNV-1a rather than DefaultHasher: DefaultHasher's seed is stable only
/// within one process for SipHash with fixed keys - actually fixed keys
/// make it cross-process stable too, but FNV-1a is deterministic by spec,
/// cheap, and dependency-free. Two components joined with `\u{1f}` so
/// ("ab","c") and ("a","bc") hash differently.
pub(crate) fn stable_fingerprint(components: &[&str]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, part) in components.iter().enumerate() {
        if i > 0 {
            hash ^= 0x1f_u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        for byte in part.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

/// Shape-based dedup over located findings: group by (path shape, sink file,
/// sink line) and keep one representative per group, the finding with the
/// most path steps (the richest path). Returns indices into `candidates`.
///
/// The engine's per-root BFS can emit several SSA variants of one flow at a
/// single sink call (different roots reaching the same argument through
/// equivalent hops). They are the same bug: same functions, same field
/// accesses, same call structure, only SSA numbering differs, which
/// `TaintPath::shape_id` ignores. Printing each variant wastes triage time
/// and buries distinct findings under noise.
fn dedup_keep_richest(candidates: &[&LocatedFinding]) -> Vec<usize> {
    // Number of steps whose span resolved to a real file position, the
    // "richest" representative is the one a consumer can annotate most.
    fn resolved(loc: &LocatedFinding) -> usize {
        loc.finding
            .path
            .spans
            .iter()
            .filter(|s| s.is_some())
            .count()
    }
    let mut best_by_shape: std::collections::HashMap<(String, &str, u32), usize> =
        std::collections::HashMap::new();
    for (i, loc) in candidates.iter().enumerate() {
        let key = (loc.finding.path.shape_id(), loc.file.as_str(), loc.line);
        match best_by_shape.get(&key).copied() {
            Some(j) if resolved(candidates[j]) >= resolved(loc) => {}
            _ => {
                best_by_shape.insert(key, i);
            }
        }
    }
    let mut kept: Vec<usize> = best_by_shape.into_values().collect();
    kept.sort_unstable();
    kept
}

#[cfg(test)]
mod shape_dedup_tests {
    use super::dedup_keep_richest;
    use frensense_engine::analysis::forward::SinkAlert;
    use frensense_engine::analysis::taint::engine::{BackwardVerdict, FindingClass, SinkFinding};
    use frensense_engine::analysis::taint::path::{PathStep, TaintPath};
    use frensense_engine::analysis::taint::role::SinkRole;
    use frensense_engine::scan::LocatedFinding;

    /// Build a finding whose path is `steps` assignments; the first
    /// `resolved` of them carry spans. Identical step sequence + tag
    /// produces an identical shape_id (variable numbers are ignored).
    fn located(file: &str, line: u32, steps: usize, resolved: usize, tag: &str) -> LocatedFinding {
        let finding = SinkFinding::builder()
            .function("handler")
            .sink("exec")
            .arg_slot(0)
            .alert(Some(SinkAlert {
                sink: "exec".to_string(),
                slot: 0,
                function: "handler".to_string(),
                class: FindingClass::Injection,
            }))
            .verdict(BackwardVerdict::Vulnerable)
            .finding_class(FindingClass::Injection)
            .role(SinkRole::Execution)
            .source_desc(Some(format!("source-{tag}")))
            .path(TaintPath {
                steps: (0..steps)
                    .map(|i| PathStep::Assignment {
                        function: format!("f{tag}"),
                        variable: i as u32,
                    })
                    .collect(),
                spans: (0..steps)
                    .map(|i| {
                        if i < resolved {
                            Some((file.to_string(), (0, 1)))
                        } else {
                            None
                        }
                    })
                    .collect(),
            })
            .build();
        LocatedFinding {
            finding,
            file: file.to_string(),
            line,
            column: 1,
            cut_sites: Vec::new(),
        }
    }

    #[test]
    fn same_shape_same_location_keeps_richest() {
        let a = located("t.ts", 3, 5, 0, "a");
        let b = located("t.ts", 3, 5, 5, "a");
        let kept = dedup_keep_richest(&[&a, &b]);
        assert_eq!(kept, vec![1], "the fully-spanned variant must win");
    }

    #[test]
    fn same_shape_different_lines_keeps_both() {
        let a = located("t.ts", 3, 5, 5, "a");
        let b = located("t.ts", 9, 5, 5, "a");
        let kept = dedup_keep_richest(&[&a, &b]);
        assert_eq!(kept.len(), 2, "distinct sink sites must both report");
    }

    #[test]
    fn same_shape_different_files_keeps_both() {
        let a = located("a.ts", 3, 5, 5, "a");
        let b = located("b.ts", 3, 5, 5, "a");
        let kept = dedup_keep_richest(&[&a, &b]);
        assert_eq!(kept.len(), 2, "cross-file same-shape flows are distinct");
    }

    #[test]
    fn first_wins_on_equal_richness() {
        let a = located("t.ts", 3, 5, 2, "a");
        let b = located("t.ts", 3, 5, 2, "a");
        let kept = dedup_keep_richest(&[&a, &b]);
        assert_eq!(kept, vec![0], "stable: the earlier candidate survives");
    }

    #[test]
    fn different_step_sequences_are_different_shapes() {
        let a = located("t.ts", 3, 3, 3, "a");
        let b = located("t.ts", 3, 5, 5, "a");
        let kept = dedup_keep_richest(&[&a, &b]);
        assert_eq!(kept.len(), 2, "longer walk = different flow = both report");
    }
}

#[cfg(test)]
mod checker_observation_tests {
    use crate::engine::Engine;

    fn scan_temp(name: &str, file: &str, source: &str) -> Vec<crate::Advisory> {
        let dir = std::env::temp_dir().join(format!("frensense-obs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join(file), source).expect("write");
        Engine::new().run(&dir.join(file)).expect("scan")
    }

    /// The origin step carries its location into the advisory, so SARIF's
    /// first codeFlow step is a real region rather than `location: null`.
    #[test]
    fn taint_steps_locate_the_origin() {
        let advisories = scan_temp(
            "origin",
            "app.py",
            "import os\nfrom flask import request\n\ndef run():\n    os.system(request.args['c'])\n",
        );
        let a = advisories
            .iter()
            .find(|a| a.rule_id.starts_with("taint."))
            .expect("taint finding");
        let (desc, location) = a.taint_steps.first().expect("origin step");
        assert!(desc.starts_with("source:"), "{desc}");
        assert!(location.is_some(), "origin step has no location: {desc}");
    }

    #[test]
    fn bare_weak_hash_renders_lang_observation() {
        let advisories = scan_temp(
            "bare",
            "app.py",
            "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n",
        );
        assert_eq!(advisories.len(), 1, "{advisories:?}");
        assert_eq!(
            advisories[0].observation,
            "Weak hash function `md5`, not acceptable for passwords or security-sensitive \
             digests (use bcrypt/argon2/scrypt or SHA-256+)"
        );
        assert_eq!(advisories[0].title, "Weak hash function");
        assert_eq!(advisories[0].rule_id, "check.weak-hash");
        assert_eq!(
            advisories[0].tags,
            ["checker", "weak_hash", "policy", "CWE-328"]
        );
    }

    #[test]
    fn selector_weak_hash_renders_selected_primitive() {
        let advisories = scan_temp(
            "selector",
            "app.ts",
            "import { createHash } from \"crypto\";\n\n\
             export function hashPassword(pw: string) {\n  \
             return createHash(\"md5\").update(pw).digest(\"hex\");\n}\n",
        );
        let finding = advisories
            .iter()
            .find(|a| a.tags.iter().any(|t| t == "weak_hash"))
            .expect("weak_hash finding");
        assert_eq!(
            finding.observation,
            "Weak hash primitive 'md5' selected by `createHash`, not acceptable \
             for passwords or security-sensitive digests (use bcrypt/argon2/scrypt \
             or SHA-256+)"
        );
    }

    #[test]
    fn credential_kdf_renders_lang_observation() {
        let advisories = scan_temp(
            "kdf",
            "app.ts",
            "export function storePassword (clearTextPassword: string) {\n  \
             return security.hash(clearTextPassword)\n}\n",
        );
        let finding = advisories
            .iter()
            .find(|a| a.tags.iter().any(|t| t == "credential_kdf_policy"))
            .expect("credential_kdf_policy finding");
        assert_eq!(
            finding.observation,
            "Credential `hash` call receives a plaintext password, password storage \
             must use a memory-hard KDF (bcrypt/argon2/scrypt), not a fast digest \
             wrapper."
        );
    }

    #[test]
    fn taint_finding_carries_stable_rule_id_cwe_and_card_advice() {
        let advisories = scan_temp(
            "taint-card",
            "app.py",
            "import os\nfrom flask import request\n\ndef run():\n    os.system(request.args['c'])\n",
        );
        let a = advisories
            .iter()
            .find(|a| a.rule_id.starts_with("taint."))
            .expect("taint finding");
        assert_eq!(a.rule_id, "taint.command-injection");
        assert_eq!(a.cwe(), ["CWE-78"]);
        assert!(a.title.starts_with("OS command injection: "), "{}", a.title);
        assert!(
            a.improvement.contains("without a shell"),
            "{}",
            a.improvement
        );
        assert!(
            !a.rule_id.contains(' ') && !a.rule_id.contains('`'),
            "rule id must not contain finding text: {}",
            a.rule_id
        );
    }
}

#[cfg(test)]
mod bundle_pattern_tests {
    //! Phase 2.3: bundle patterns join to findings through
    //! `BundlePattern::rules` and overlay the consumer advisory path.

    use super::{advisory_from_checker, apply_bundle_pattern};
    use crate::Severity;
    use crate::engine::Engine;
    use frensense_bundler::format::{BundlePattern, BundlePayload, write_bundle};
    use frensense_engine::analysis::taint::facts::Provenance;
    use frensense_engine::checks::CheckerFinding;

    fn checker(rule: &str, message: &str) -> CheckerFinding {
        CheckerFinding {
            function: "handler".to_string(),
            rule: rule.to_string(),
            message: message.to_string(),
            params: vec![],
            span: None,
            severity: String::new(),
            provenance: Provenance::Spec,
        }
    }

    fn checker_with(rule: &str, message: &str, severity: &str) -> CheckerFinding {
        CheckerFinding {
            severity: severity.to_string(),
            ..checker(rule, message)
        }
    }

    fn pattern(rules: &[&str]) -> BundlePattern {
        BundlePattern {
            id: "family-a".to_string(),
            observation: Some("family observation".to_string()),
            impact: Some("family impact".to_string()),
            improvement: Some("family fix".to_string()),
            cwe: Some("CWE-79".to_string()),
            cvss: Some(7.5),
            owasp: Some("A03:2021".to_string()),
            severity: Some("Critical".to_string()),
            rules: rules.iter().map(|r| r.to_string()).collect(),
        }
    }

    fn pattern_map(rules: &[&str]) -> rustc_hash::FxHashMap<String, BundlePattern> {
        let mut map = rustc_hash::FxHashMap::default();
        for r in rules {
            map.insert(r.to_string(), pattern(rules));
        }
        map
    }

    #[test]
    fn fact_severity_outranks_the_rule_registry() {
        let registry = advisory_from_checker(
            &checker("weak_hash", ""),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &rustc_hash::FxHashMap::default(),
        );
        assert_eq!(registry.severity, Severity::Warning, "registry baseline");

        // Promotion: the fact concluded this finding is critical.
        let promoted = advisory_from_checker(
            &checker_with("weak_hash", "", "critical"),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &rustc_hash::FxHashMap::default(),
        );
        assert_eq!(promoted.severity, Severity::Critical);

        // Demotion: the fact says low; `low` is part of the six-label
        // vocabulary now, not an unparsed label that silently keeps warning.
        let demoted = advisory_from_checker(
            &checker_with("weak_hash", "", "low"),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &rustc_hash::FxHashMap::default(),
        );
        assert_eq!(demoted.severity, Severity::Info);
    }

    /// A bundle pattern is the last word on severity: it overrides both the
    /// registry and the fact.
    #[test]
    fn pattern_severity_overlays_the_fact_severity() {
        let advisories = advisory_from_checker(
            &checker_with("policy_custom_rule", "", "low"),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &pattern_map(&["policy_custom_rule"]),
        );
        assert_eq!(advisories.severity, Severity::Critical);
    }

    #[test]
    fn bundle_pattern_uses_the_shared_six_label_vocabulary() {
        let mut advisory = advisory_from_checker(
            &checker("policy_custom_rule", ""),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &rustc_hash::FxHashMap::default(),
        );
        let mut p = pattern(&[]);
        p.severity = Some("high".to_string());
        apply_bundle_pattern(&mut advisory, &p);
        assert_eq!(advisory.severity, Severity::Warning);
        p.severity = Some("low".to_string());
        apply_bundle_pattern(&mut advisory, &p);
        assert_eq!(advisory.severity, Severity::Info);
    }

    #[test]
    fn pattern_overlays_registry_when_rules_match() {
        let advisories = super::advisory_from_checker(
            &checker("policy_custom_rule", ""),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &pattern_map(&["policy_custom_rule"]),
        );
        assert_eq!(advisories.severity, Severity::Critical);
        assert_eq!(advisories.observation, "family observation");
        assert_eq!(advisories.impact, "family impact");
        assert_eq!(advisories.improvement, "family fix");
        assert_eq!(
            advisories.tags,
            [
                "checker",
                "policy_custom_rule",
                "policy",
                "CWE-79",
                "CVSS:7.5",
                "A03:2021"
            ]
        );
    }

    #[test]
    fn fact_prose_wins_over_pattern_observation() {
        let advisories = advisory_from_checker(
            &checker("policy_custom_rule", "fact-authored prose"),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &pattern_map(&["policy_custom_rule"]),
        );
        assert_eq!(advisories.observation, "fact-authored prose");
        assert_eq!(
            advisories.severity,
            Severity::Critical,
            "severity overlay is independent of prose precedence"
        );
    }

    #[test]
    fn unknown_pattern_severity_keeps_registry_tier() {
        let mut p = pattern(&["policy_custom_rule"]);
        p.severity = Some("Bogus".to_string());
        let mut advisories = advisory_from_checker(
            &checker("policy_custom_rule", ""),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &rustc_hash::FxHashMap::default(),
        );
        let registry_tier = advisories.severity;
        apply_bundle_pattern(&mut advisories, &p);
        assert_eq!(advisories.severity, registry_tier);
    }

    #[test]
    fn unmatched_rule_keeps_registry_behavior() {
        let advisories = advisory_from_checker(
            &checker("policy_custom_rule", ""),
            "src/app.ts",
            3,
            1,
            Engine::next_file_id(0),
            &pattern_map(&["some_other_rule"]),
        );
        assert_eq!(advisories.severity, Severity::Warning);
        assert!(
            !advisories.tags.iter().any(|t| t.starts_with("CWE-")),
            "no pattern overlay without a rules match: {:?}",
            advisories.tags
        );
    }

    /// End-to-end: a loaded bundle's pattern reaches a real scan through
    /// the load -> index -> advisory path.
    #[test]
    fn bundle_loaded_pattern_reaches_scan_advisories() {
        let payload = BundlePayload::new(
            vec![pattern(&["weak_hash"])],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        let bytes: &'static [u8] = Box::leak(
            write_bundle(&payload, 1)
                .expect("bundle writes")
                .into_boxed_slice(),
        );

        let dir =
            std::env::temp_dir().join(format!("frensense-bundle-pattern-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let source =
            "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n";
        std::fs::write(dir.join("app.py"), source).expect("write");
        let mut engine = Engine::new();
        engine.set_corpus_bundle(bytes);
        let advisories = engine.run(&dir.join("app.py")).expect("scan");
        let finding = advisories
            .iter()
            .find(|a| a.tags.iter().any(|t| t == "weak_hash"))
            .expect("weak_hash finding");
        assert_eq!(finding.severity, Severity::Critical, "{finding:?}");
        assert_eq!(finding.observation, "family observation", "{finding:?}");
        assert!(
            finding.tags.iter().any(|t| t == "CWE-79"),
            "{:?}",
            finding.tags
        );
    }
}

#[cfg(test)]
mod skipped_language_tests {
    use crate::engine::Engine;

    /// A mixed tree scans what it supports and names what it skipped. This is
    /// the user-facing half of the fix: the advisory list is unchanged, but
    /// the caller can now say "1 Ruby file was not analyzed".
    #[test]
    fn run_surfaces_source_files_in_unsupported_languages() {
        let dir =
            std::env::temp_dir().join(format!("frensense-skipped-langs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("app.py"), "def run():\n    pass\n").expect("write python");
        std::fs::write(dir.join("app.rb"), "puts 1\n").expect("write ruby");
        std::fs::write(dir.join("notes.md"), "# not source\n").expect("write markdown");

        let mut engine = Engine::new();
        let advisories = engine.run(&dir).expect("scan mixed tree");
        assert!(advisories.is_empty(), "{advisories:?}");

        let skipped = engine.take_skipped_unsupported();
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert_eq!(skipped[0].language, "Ruby");
        assert!(skipped[0].path.ends_with("app.rb"), "{skipped:?}");
        // Taken once, then empty.
        assert!(engine.take_skipped_unsupported().is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }
}
