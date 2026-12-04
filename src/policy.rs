// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Reporting policy: which engine findings become advisories, which survive
//! the severity/confidence floor (ENGINE_PURITY_REFACTOR 1.3), and what the
//! report may claim the scan actually covered ([`Coverage`]).
//!
//! The engine emits verdicts; what becomes a *reported* advisory is
//! consumer policy. This module is the only place that answers
//!
//! 1. which engine findings become advisories ([`reports_finding`]),
//! 2. which advisories survive the severity/confidence floor ([`apply`]), and
//! 3. how much of the input the scan really inspected ([`Coverage`]).
//!
//! [`crate::reporter`] renders what survives; nothing else filters.
//! The `--explain` "why the engine stayed silent" map lives in
//! [`crate::explain`].

use crate::engine::files::ExcludedPath;

mod exclusions;

use crate::{Advisory, Profile, RuleTier, Severity};
pub use exclusions::Exclusions;
use frensense_engine::analysis::taint::engine::{BackwardVerdict, FindingClass, SinkFinding};
use frensense_engine::scan::ScanResult;
use frensense_lang::rule_card;
use std::collections::{BTreeMap, BTreeSet};

/// Parse a severity threshold label strictly, from the one shared six-label
/// vocabulary ([`frensense_lang::severity::SEVERITY_LABELS`]).
///
/// # Errors
/// Returns the accepted labels when `label` is not one of them. Callers must
/// surface this error: mapping an unknown threshold to [`Severity::Info`]
/// silently applies the least restrictive floor, disabling the filter the
/// caller asked for.
pub fn severity_from_label(label: &str) -> Result<Severity, String> {
    Severity::parse_label(label).ok_or_else(|| {
        format!(
            "unknown severity level '{label}' (expected one of: {})",
            frensense_lang::severity::SEVERITY_LABELS.join(", ")
        )
    })
}

/// Engine output that becomes an advisory: a vulnerable verdict on a
/// dangerous sink slot (sink-signature aware), whose sink names a
/// vulnerability class.
///
/// `alert` is `None` exactly when the slot is a safe channel - the engine
/// already evaluated per-slot danger (`jwt.verify(token, secret)` slot 1 =
/// secret, `query(sql, params)` slot 1+ = binding channel). A
/// [`BackwardVerdict::Vulnerable`] verdict on a non-dangerous slot must
/// not become an advisory.
///
/// The class comes from the rule card the finding reports under (see
/// [`frensense_lang::rule_card`]). A sink whose label is unknown and whose
/// role pins no class resolves to a fallback card ("untrusted data reaches
/// a sensitive operation"), which tells the reader only that tainted data
/// went somewhere: nothing to fix, suppress or trend. Those findings are
/// dropped here, so no surface (CLI, MCP, LSP, SARIF) reports them and
/// `--explain` lists the sink as silent instead.
#[must_use]
pub fn reports_finding(f: &SinkFinding) -> bool {
    if f.verdict != BackwardVerdict::Vulnerable || f.alert.is_none() {
        return false;
    }
    !rule_card::taint_card(
        f.label.as_deref(),
        f.role,
        matches!(f.finding_class, FindingClass::Idor),
    )
    .is_generic()
}

/// Apply the reporting floor: drop advisories below `min_confidence` or
/// under the severity floor (`None` = every tier; `Some(Severity::Info)`
/// is the no-op floor, so tool surfaces that default to `"info"` pass
/// everything through). Uses [`Profile::Default`].
#[must_use]
pub fn apply(
    advisories: Vec<Advisory>,
    min_confidence: f64,
    severity_floor: Option<Severity>,
) -> Vec<Advisory> {
    apply_with_profile(advisories, min_confidence, severity_floor, Profile::Default).0
}

/// Apply the reporting floor and active scan profile, with `enable_hygiene`
/// selecting a health-only result mode. In health-only mode, non-hygiene
/// advisories are excluded even if the active profile would normally include them.
/// Returns the surviving advisories and the count of hidden findings by tier.
#[must_use]
pub fn apply_with_profile_and_hygiene(
    advisories: Vec<Advisory>,
    min_confidence: f64,
    severity_floor: Option<Severity>,
    profile: Profile,
    enable_hygiene: bool,
) -> (Vec<Advisory>, BTreeMap<RuleTier, usize>) {
    let (kept, hidden_by_tier, _, _) = apply_with_profile_and_hygiene_counted(
        advisories,
        min_confidence,
        severity_floor,
        profile,
        enable_hygiene,
    );
    (kept, hidden_by_tier)
}

/// Apply the reporting policy and also count findings dropped by confidence
/// and severity floors. A finding is assigned to the first gate that drops it.
#[must_use]
pub fn apply_with_profile_and_hygiene_counted(
    advisories: Vec<Advisory>,
    min_confidence: f64,
    severity_floor: Option<Severity>,
    profile: Profile,
    enable_hygiene: bool,
) -> PolicyOutcome {
    let hygiene_severity_floor = if severity_floor == Some(Severity::Warning)
        && (enable_hygiene || profile == Profile::Strict)
    {
        Some(Severity::Info)
    } else {
        severity_floor
    };
    apply_with_profile_and_hygiene_counted_with_floor(
        advisories,
        min_confidence,
        severity_floor,
        hygiene_severity_floor,
        severity_floor,
        profile,
        enable_hygiene,
    )
}

pub(crate) fn apply_with_profile_and_hygiene_counted_with_floor(
    advisories: Vec<Advisory>,
    min_confidence: f64,
    severity_floor: Option<Severity>,
    hygiene_severity_floor: Option<Severity>,
    policy_severity_floor: Option<Severity>,
    profile: Profile,
    enable_hygiene: bool,
) -> PolicyOutcome {
    apply_with_profile_modes_counted(
        advisories,
        min_confidence,
        SeverityFloors {
            security: severity_floor,
            hygiene: hygiene_severity_floor,
            policy: policy_severity_floor,
        },
        profile,
        enable_hygiene,
        false,
    )
}

/// What a filtering pass hands back: the surviving advisories, the count it
/// hid per tier, and the counts that fell below the confidence and severity
/// floors.
pub(crate) type PolicyOutcome = (Vec<Advisory>, BTreeMap<RuleTier, usize>, usize, usize);

/// The severity floors a run reports at, one per report mode.
///
/// They always travel together - the ordinary security floor, the health floor
/// (lowered so `--hygiene` is not hidden by the warning default) and the policy
/// floor - so they arrive as one value instead of three positional arguments.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SeverityFloors {
    pub(crate) security: Option<Severity>,
    pub(crate) hygiene: Option<Severity>,
    pub(crate) policy: Option<Severity>,
}

pub(crate) fn apply_with_profile_modes_counted(
    advisories: Vec<Advisory>,
    min_confidence: f64,
    floors: SeverityFloors,
    profile: Profile,
    enable_hygiene: bool,
    enable_policy: bool,
) -> PolicyOutcome {
    let mut kept = Vec::new();
    let mut hidden_by_tier = BTreeMap::new();
    let mut below_confidence = 0;
    let mut below_severity = 0;

    for a in advisories {
        // `policy_finding` is the marker a policy conclusion carries; the
        // plain `policy` tag is also every built-in checker card's family
        // name, so selecting on it here hid checker findings from a normal
        // scan (`--policy` was the only way to see a weak hash).
        let is_policy = a.tags.iter().any(|tag| tag == "policy_finding");
        let tier_allowed = if is_policy {
            enable_policy
        } else if enable_hygiene {
            a.tier == RuleTier::Hygiene
        } else {
            profile.includes_tier(a.tier)
        };
        if !tier_allowed {
            *hidden_by_tier.entry(a.tier).or_insert(0) += 1;
            continue;
        }
        if a.confidence < min_confidence {
            below_confidence += 1;
            continue;
        }
        let effective_severity_floor = if is_policy {
            floors.policy.or(floors.security)
        } else if a.tier == RuleTier::Hygiene {
            floors.hygiene.or(floors.security)
        } else {
            floors.security
        };
        if !effective_severity_floor.is_none_or(|floor| a.severity.meets_threshold(floor)) {
            below_severity += 1;
            continue;
        }
        kept.push(a);
    }

    (kept, hidden_by_tier, below_confidence, below_severity)
}

/// Apply the reporting floor and active scan profile: drop advisories below
/// `min_confidence`, under `severity_floor`, or excluded by `profile`.
/// Returns the surviving advisories and the count of hidden findings by tier.
#[must_use]
pub fn apply_with_profile(
    advisories: Vec<Advisory>,
    min_confidence: f64,
    severity_floor: Option<Severity>,
    profile: Profile,
) -> (Vec<Advisory>, BTreeMap<RuleTier, usize>) {
    apply_with_profile_and_hygiene(advisories, min_confidence, severity_floor, profile, false)
}

/// How many file names / unresolved sites a report keeps. Matches the
/// engine's telemetry sample cap (`telemetry::PARTIAL_SAMPLE`) so a
/// whole-tree scan cannot inflate the report envelope.
pub const COVERAGE_SAMPLE: usize = 25;

/// One sink argument the backward walk reached but could not decide.
///
/// A taint walk that meets a value it cannot resolve (dynamic dispatch,
/// reflection, an unmodeled callee) ends `Unknown` rather than `Clean`. The
/// engine has always counted those; this names them so "we could not decide"
/// stops looking like "there was nothing to decide".
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnresolvedSite {
    /// Path exactly as the scan submitted it.
    pub file: String,
    /// 1-based line of the sink call (`0` when lowering recorded no span).
    pub line: u32,
    /// Sink name the engine recognized.
    pub sink: String,
}

/// What a scan *covered*, as distinct from what it *concluded*.
///
/// "No findings" has two meanings the report used to collapse into one word:
///
/// 1. the engine inspected the dangerous operations in this code and no
///    attacker source reached them, or
/// 2. the engine never looked at the code at all - a file in a language with
///    no spec, a file that failed to lower, or a file where nothing it models
///    as dangerous appeared.
///
/// The second is a statement about the engine, not about the code, and
/// printing one verdict for both makes a no-findings scan unfalsifiable. Both
/// are true at once on a large corpus: on the OWASP Benchmark for Python, 622
/// of 1,230 files yield no recognized sink site.
///
/// Every count is derived from data the scan already produces (findings plus
/// `ScanTelemetry`), so this costs one pass over values the consumer already
/// receives and works on any language. No engine change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    /// Source files the walk found: every supported file submitted for
    /// analysis plus every source file whose language has no engine spec.
    /// The denominator of "N of M files scanned".
    pub files_found: usize,
    /// Files successfully read, parsed, and lowered.
    pub files_analyzed: usize,
    /// Supported files that could not be read, parsed, or lowered.
    pub files_failed: usize,
    /// Source files dropped without analysis because the engine has no spec
    /// for their language.
    pub files_unsupported: usize,
    /// Distinct sink call sites the engine recognized (`file`, `line`, sink).
    /// Every verdict counts: a recognized site is one the engine reasoned
    /// about, whether or not it produced an advisory.
    pub sink_sites: usize,
    /// Analyzed files that yielded at least one recognized sink site.
    pub files_with_sink_sites: usize,
    /// Analyzed files that yielded none. For these, "no findings" describes
    /// the engine's vocabulary, not the code.
    pub files_without_sink_sites: usize,
    /// First [`COVERAGE_SAMPLE`] such files, sorted.
    pub no_sink_files: Vec<String>,
    /// Distinct sink sites whose walk ended `Unknown`.
    pub unresolved_sites: usize,
    /// First [`COVERAGE_SAMPLE`] unresolved sites, sorted by file/line/sink.
    pub unresolved_sample: Vec<UnresolvedSite>,
}

impl Coverage {
    /// Derive coverage from one scan's findings and input accounting.
    ///
    /// `considered` is the set of paths the runner submitted for lowering;
    /// it is only used to name files for the sample, never to count them
    /// (the scan's own `scanned` count is authoritative).
    /// `files_unsupported` is the number of source files the walk skipped
    /// because their language has no spec - the runner knows it from its
    /// collected-file list, the engine telemetry does not.
    #[must_use]
    pub fn from_scan(result: &ScanResult, considered: &[String], files_unsupported: usize) -> Self {
        let mut sites: BTreeSet<(&str, u32, &str)> = BTreeSet::new();
        let mut recognized: BTreeSet<&str> = BTreeSet::new();
        let mut unresolved: BTreeSet<UnresolvedSite> = BTreeSet::new();
        for located in &result.located {
            sites.insert((
                located.file.as_str(),
                located.line,
                located.finding.sink.as_str(),
            ));
            recognized.insert(located.file.as_str());
            if located.finding.verdict == BackwardVerdict::Unknown {
                unresolved.insert(UnresolvedSite {
                    file: located.file.clone(),
                    line: located.line,
                    sink: located.finding.sink.clone(),
                });
            }
        }
        // A non-dataflow checker finding (weak hash, insecure cookie) is also
        // recognition: the engine understood an operation in that file.
        for located in &result.located_checker {
            recognized.insert(located.file.as_str());
        }

        let input = &result.telemetry.input;
        let files_analyzed = input.scanned;
        let files_with_sink_sites = recognized.len();
        // A file that failed to lower is not evidence about the engine's
        // vocabulary, and it is already counted (and named) as a failure.
        let failed: BTreeSet<&str> = input.failed_files.iter().map(String::as_str).collect();
        let mut no_sink_files: Vec<String> = considered
            .iter()
            .filter(|path| !recognized.contains(path.as_str()))
            .filter(|path| !failed.contains(path.as_str()))
            .cloned()
            .collect();
        no_sink_files.sort();
        no_sink_files.dedup();
        no_sink_files.truncate(COVERAGE_SAMPLE);

        Coverage {
            files_found: input.submitted + files_unsupported,
            files_analyzed,
            files_failed: input.failed,
            files_unsupported,
            sink_sites: sites.len(),
            files_with_sink_sites,
            files_without_sink_sites: files_analyzed.saturating_sub(files_with_sink_sites),
            no_sink_files,
            unresolved_sites: unresolved.len(),
            unresolved_sample: unresolved.into_iter().take(COVERAGE_SAMPLE).collect(),
        }
    }

    /// Record what the default exclusion rules skipped. Source files inside
    /// excluded paths join the denominator (`files_found`) and count as not
    /// analyzed, so a scan that skipped real code cannot read as complete.
    #[must_use]
    pub fn with_excluded(mut self, excluded: &[ExcludedPath]) -> Self {
        let hidden: usize = excluded.iter().map(|e| e.source_files.unwrap_or(0)).sum();
        self.files_found += hidden;
        self
    }

    /// Source files the walk found but never analyzed because a default
    /// exclusion rule skipped their directory or the file itself, as distinct
    /// from files that failed and files whose language has no spec.
    #[must_use]
    pub fn files_excluded(&self) -> usize {
        self.files_not_analyzed()
            .saturating_sub(self.files_failed + self.files_unsupported)
    }

    /// Source files the scan found but did not analyze: unsupported languages,
    /// read/parse/lower failures, and files the default exclusion rules
    /// skipped. The "M - N" in "N of M files scanned".
    #[must_use]
    pub fn files_not_analyzed(&self) -> usize {
        self.files_found.saturating_sub(self.files_analyzed)
    }

    /// Fold one scan's coverage into a running total. Multi-path and
    /// `--diff-only` runs scan one file at a time, so their report is the
    /// union, not the last run's numbers.
    pub fn merge(&mut self, other: Coverage) {
        self.files_found += other.files_found;
        self.files_analyzed += other.files_analyzed;
        self.files_failed += other.files_failed;
        self.files_unsupported += other.files_unsupported;
        self.sink_sites += other.sink_sites;
        self.files_with_sink_sites += other.files_with_sink_sites;
        self.files_without_sink_sites += other.files_without_sink_sites;
        self.unresolved_sites += other.unresolved_sites;
        self.no_sink_files.extend(other.no_sink_files);
        self.no_sink_files.sort();
        self.no_sink_files.dedup();
        self.no_sink_files.truncate(COVERAGE_SAMPLE);
        self.unresolved_sample.extend(other.unresolved_sample);
        self.unresolved_sample.sort();
        self.unresolved_sample.dedup();
        self.unresolved_sample.truncate(COVERAGE_SAMPLE);
    }

    /// True when the scan recognized at least one sink site somewhere. A
    /// scan that recognized nothing has no basis to describe the code.
    #[must_use]
    pub fn recognized_anything(&self) -> bool {
        self.files_with_sink_sites > 0
    }

    /// True when every sink site the scan recognized was decided.
    #[must_use]
    pub fn fully_resolved(&self) -> bool {
        self.unresolved_sites == 0
    }
}

#[cfg(test)]
#[path = "policy/tests.rs"]
mod tests;
