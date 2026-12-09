// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

mod angular_graph;
mod angular_scope;
mod angular_syntax;
mod bundle_scopes;
pub(crate) mod runner;

use crate::{FileId, Severity};
use std::path::PathBuf;

/// The scan engine.
///
/// Configuration is minimal by design: the analysis knowledge lives in the
/// language specs (`frensense-lang`) and the `.frc` bundle's learned facts,
/// not in knobs on this struct.
#[derive(Debug)]
pub struct Engine {
    /// Optional `.frc` bundle bytes (static) whose learned facts are merged
    /// over the built-in fact table.
    pub(crate) corpus_bundle: Option<&'static [u8]>,
    /// Optional `.frc` bundle loaded from disk at scan time.
    pub(crate) corpus_bundle_path: Option<PathBuf>,
    pub(crate) severity_filter: Option<Severity>,
    pub(crate) language_filter: Option<Vec<&'static str>>,
    pub(crate) min_confidence: f64,
    /// When `true`, the runner records every explored sink argument that
    /// did NOT become an advisory (see [`crate::explain::ExplainRecord`]),
    /// surfaced via [`Engine::take_explain`] under `--explain`.
    pub(crate) explain: bool,
    /// When `true` (`--show-suppressed`), also record flows silenced by a
    /// bundle sanitizer fact, with its family and class provenance, even
    /// without `--explain`.
    pub(crate) show_suppressed: bool,
    /// When `true` (`--show-flows`), the taint advisory TEXT also embeds
    /// the full source→sink flow. `taint_steps`/SARIF `codeFlows` carry
    /// the path unconditionally now (WI-54); this knob only governs the
    /// text observation, the debug-grade detail of a terse text report.
    pub(crate) show_flows: bool,
    /// Precision profile governing reportable finding tiers.
    pub(crate) profile: crate::Profile,
    /// When `true` (`--hygiene`), select health-only output: report hygiene findings
    /// and exclude vulnerability findings regardless of the active scan profile.
    pub(crate) enable_hygiene: bool,
    /// When `true` (`--policy`), report only repository/corpus policy findings.
    pub(crate) enable_policy: bool,
    /// Severity floor used specifically for hygiene-tier advisories.
    pub(crate) hygiene_severity_filter: Option<crate::Severity>,
    /// Severity floor used specifically for policy advisories.
    pub(crate) policy_severity_filter: Option<crate::Severity>,
    /// Optional cyclomatic complexity limit override (`--max-complexity`).
    pub(crate) max_complexity: Option<usize>,
    /// Rule ids suppressed by `--disable-rule` or `[rules] disable`.
    pub(crate) disabled_rules: std::collections::BTreeSet<String>,
    /// Overrides for the default file-collection exclusions.
    pub(crate) collect_options: crate::engine::files::CollectOptions,
    /// When set, only these rule ids are reported (`--only`).
    pub(crate) only_rules: Option<std::collections::BTreeSet<String>>,
    /// Silent-finding records from the most recent `run` (when `explain`).
    pub(crate) explain_records: Vec<crate::explain::ExplainRecord>,
    /// Calls the most recent `run` had no fact for, from the silent findings'
    /// cut sites. Collected whether or not `--explain` is set: a scan that
    /// traced every flow must be able to name the vocabulary it lacked.
    pub(crate) knowledge_gaps: Vec<frensense_engine::scan::KnowledgeGap>,
    /// Functions the per-function work budget pushed into the degraded
    /// (flow-insensitive) form, accumulated across `run` calls and surfaced
    /// via [`Engine::take_incomplete`] so the report can list them under
    /// `analysis_incomplete` instead of silently weakening those results.
    pub(crate) analysis_incomplete: Vec<frensense_engine::scan::IncompleteFunction>,
    /// Source files skipped by the most recent `run` because the engine has
    /// no language spec for them. Surfaced via
    /// [`Engine::take_skipped_unsupported`] so the report can say which
    /// languages it did not analyze instead of describing a partial scan as
    /// complete.
    pub(crate) skipped_unsupported: Vec<crate::engine::files::UnsupportedSourceFile>,
    /// Hidden finding counts grouped by tier.
    pub(crate) hidden_by_tier: std::collections::BTreeMap<crate::RuleTier, usize>,
    /// Accumulated telemetry across scanned language groups.
    pub(crate) telemetry: frensense_engine::telemetry::ScanTelemetry,
    /// What the most recent `run` covered: source files found versus
    /// analyzed, sink sites inspected, files with none, and sites the walk
    /// left undecided. Surfaced via [`Engine::take_coverage`] so a "no
    /// findings" report can say whether it means "inspected, no finding" or
    /// "nothing recognized".
    pub(crate) coverage: crate::policy::Coverage,
    /// Paths the most recent run skipped by the default exclusion rules, with
    /// the source files each hid. Surfaced via [`Engine::take_excluded`].
    pub(crate) excluded: Vec<crate::engine::files::ExcludedPath>,
}

impl Engine {
    #[must_use]
    pub fn new() -> Self {
        Self {
            corpus_bundle: None,
            corpus_bundle_path: None,
            severity_filter: None,
            language_filter: None,
            min_confidence: 0.0,
            explain: false,
            show_suppressed: false,
            show_flows: false,
            profile: crate::Profile::Default,
            enable_hygiene: false,
            enable_policy: false,
            hygiene_severity_filter: None,
            policy_severity_filter: None,
            max_complexity: None,
            disabled_rules: std::collections::BTreeSet::new(),
            only_rules: None,
            collect_options: crate::engine::files::CollectOptions::default(),
            explain_records: Vec::new(),
            knowledge_gaps: Vec::new(),
            analysis_incomplete: Vec::new(),
            skipped_unsupported: Vec::new(),
            hidden_by_tier: std::collections::BTreeMap::new(),
            telemetry: frensense_engine::telemetry::ScanTelemetry::default(),
            coverage: crate::policy::Coverage::default(),
            excluded: Vec::new(),
        }
    }

    /// Provide a `.frc` bundle (static bytes) whose learned facts teach the
    /// engine additional sinks/sanitizers/guards.
    pub fn set_corpus_bundle(&mut self, bundle: &'static [u8]) {
        self.corpus_bundle = Some(bundle);
    }

    /// Provide a `.frc` bundle loaded from disk (mut + scan workflow).
    pub fn set_corpus_bundle_path(&mut self, path: PathBuf) {
        self.corpus_bundle_path = Some(path);
    }

    pub fn set_severity_filter(&mut self, severity: Option<Severity>) {
        self.severity_filter = severity;
    }

    pub fn set_language_filter(&mut self, extensions: Vec<&'static str>) {
        self.language_filter = Some(extensions);
    }

    pub fn set_min_confidence(&mut self, min: f64) {
        self.min_confidence = min;
    }

    /// Enable `--explain`: record every silent sink argument (not reported)
    /// with the reason the engine stayed silent, for later retrieval via
    /// [`Engine::take_explain`].
    pub fn set_explain(&mut self, on: bool) {
        self.explain = on;
    }

    /// Adjust the default file exclusions (`--include-dir`,
    /// `--no-default-excludes`).
    pub fn set_collect_options(&mut self, include_dirs: Vec<String>, no_default_excludes: bool) {
        self.collect_options = crate::engine::files::CollectOptions {
            include_dirs,
            no_default_excludes,
        };
    }

    /// Set the user's rule filters (`--disable-rule`, `--only`, config).
    pub fn set_rule_filters(&mut self, disable: Vec<String>, only: Vec<String>) {
        self.disabled_rules = disable.into_iter().collect();
        if only.is_empty() {
            self.only_rules = None;
        } else {
            self.only_rules = Some(only.into_iter().collect());
        }
    }

    /// Enable `--show-suppressed`: record flows a bundle sanitizer fact
    /// silenced, naming the fact, family and class.
    pub fn set_show_suppressed(&mut self, on: bool) {
        self.show_suppressed = on;
    }

    /// Enable `--show-flows`: taint advisories embed the full source→sink
    /// flow in the observation text as well. `taint_steps` (and SARIF
    /// codeFlows) are always populated since WI-54; this only widens the
    /// text observation.
    pub fn set_show_flows(&mut self, on: bool) {
        self.show_flows = on;
    }

    /// Take the explain records collected by the most recent `run`.
    /// Returns an empty vec when `--explain` was not enabled.
    #[must_use]
    pub fn take_explain(&mut self) -> Vec<crate::explain::ExplainRecord> {
        std::mem::take(&mut self.explain_records)
    }

    /// Take the calls the most recent `run` had no fact for, so a complete
    /// scan can name what it could not conclude for want of vocabulary.
    #[must_use]
    pub fn take_knowledge_gaps(&mut self) -> Vec<frensense_engine::scan::KnowledgeGap> {
        std::mem::take(&mut self.knowledge_gaps)
    }

    /// Take the functions analyzed in degraded form because their
    /// per-function work budget expired (accumulated across `run` calls).
    /// Empty when every function was analyzed fully.
    #[must_use]
    pub fn take_incomplete(&mut self) -> Vec<frensense_engine::scan::IncompleteFunction> {
        std::mem::take(&mut self.analysis_incomplete)
    }

    /// Take the source files the most recent `run` skipped because their
    /// language has no engine spec. A scan that reports findings while
    /// silently ignoring the Python half of a repo is not complete, and the
    /// caller is expected to say so.
    #[must_use]
    pub fn take_skipped_unsupported(&mut self) -> Vec<crate::engine::files::UnsupportedSourceFile> {
        std::mem::take(&mut self.skipped_unsupported)
    }

    /// Set the scan profile governing which rule tiers are reported.
    pub fn set_profile(&mut self, profile: crate::Profile) {
        self.profile = profile;
    }

    /// Enable health-only output (such as function_complexity).
    pub fn set_enable_hygiene(&mut self, on: bool) {
        self.enable_hygiene = on;
    }

    /// Enable policy-only output.
    ///
    /// When enabled, repository/corpus policy and learned structural
    /// findings are retained while taint, built-in security, and health
    /// findings are excluded.
    pub(crate) fn set_enable_policy(&mut self, on: bool) {
        self.enable_policy = on;
    }

    pub(crate) fn set_hygiene_severity_filter(&mut self, severity: Option<crate::Severity>) {
        self.hygiene_severity_filter = severity;
    }

    pub(crate) fn set_policy_severity_filter(&mut self, severity: Option<crate::Severity>) {
        self.policy_severity_filter = severity;
    }

    /// Set a custom cyclomatic complexity ceiling for the function_complexity check.
    /// Setting this automatically enables hygiene rules.
    pub fn set_max_complexity(&mut self, max: Option<usize>) {
        self.max_complexity = max;
        if max.is_some() {
            self.enable_hygiene = true;
        }
    }

    /// The active scan profile.
    #[must_use]
    pub fn profile(&self) -> crate::Profile {
        self.profile
    }

    /// Take the counts of hidden findings by tier collected by the most recent `run`.
    #[must_use]
    pub fn take_hidden_by_tier(&mut self) -> std::collections::BTreeMap<crate::RuleTier, usize> {
        std::mem::take(&mut self.hidden_by_tier)
    }

    /// Take the scan telemetry collected by the most recent `run`.
    #[must_use]
    pub fn take_telemetry(&mut self) -> frensense_engine::telemetry::ScanTelemetry {
        std::mem::take(&mut self.telemetry)
    }

    /// Take what the most recent `run` covered: files found versus analyzed,
    /// sink sites inspected, which files yielded none, and which sites it
    /// left undecided. A consumer that reports "no findings" must consult
    /// this, or it cannot tell "inspected, no finding" from "nothing
    /// recognized".
    #[must_use]
    pub fn take_coverage(&mut self) -> crate::policy::Coverage {
        std::mem::take(&mut self.coverage)
    }

    /// Take the paths the most recent `run` skipped by the default exclusion
    /// rules, with the reason and the source files each hid. [`Coverage`]
    /// counts them; this names them.
    ///
    /// [`Coverage`]: crate::policy::Coverage
    #[must_use]
    pub fn take_excluded(&mut self) -> Vec<crate::engine::files::ExcludedPath> {
        std::mem::take(&mut self.excluded)
    }

    /// Register a synthetic file id for a scanned path (used by the runner
    /// when converting findings to advisories).
    #[allow(dead_code)]
    pub(crate) fn next_file_id(seq: usize) -> FileId {
        FileId(u32::try_from(seq).unwrap_or(u32::MAX))
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "stable_id_tests.rs"]
mod stable_id_tests;
