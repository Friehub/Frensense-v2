// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use crate::Severity;
use std::path::PathBuf;

mod rule_config;
pub use rule_config::read_rule_config;

/// CLI options for the deterministic dataflow compiler scan.
///
/// `#[non_exhaustive]`: an evolving options DTO. New flags (e.g. `explain` in
/// 0.8.0) are added as minor releases; construct via [`super::parse_options`],
/// not literals.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct CliOptions {
    /// Positional scan target paths (files or directories).
    pub paths: Vec<PathBuf>,
    /// Report format: "text", "json", "sarif", "github".
    pub format: String,
    /// Optional output file to write the report to.
    pub output_path: Option<PathBuf>,
    /// Fail with exit code 1 if any findings are found.
    pub is_strict: bool,
    /// Minimum severity floor: critical, high, medium, warning, low, info.
    /// Default: warning.
    pub severity_filter: Option<Severity>,
    /// Whether `--severity` was explicitly supplied. Used to keep the default
    /// warning floor from hiding low-severity hygiene findings.
    pub(crate) severity_explicit: bool,
    /// Language filter (e.g., rust, go, typescript, javascript, python, c).
    pub language_filter: Option<String>,
    /// .frc bundle providing learned facts and advisory patterns.
    pub corpus_bundle_path: Option<PathBuf>,
    /// Save current findings as a baseline JSON artifact.
    pub emit_baseline_path: Option<String>,
    /// Compare findings against a baseline and fail on new findings.
    pub compare_baseline_path: Option<String>,
    /// Only scan files modified relative to git HEAD.
    pub diff_only: bool,
    /// Record every silent sink argument (why the engine stayed quiet).
    pub explain: bool,
    /// Show flows silenced by a bundle sanitizer fact, with the fact's
    /// family and class provenance (`--show-suppressed`).
    pub show_suppressed: bool,
    /// Write the `--explain` records as JSON to this file (implies `--explain`).
    pub explain_json_path: Option<PathBuf>,
    /// Include the taint-path flow (source→sink SSA steps) in the text
    /// observation. JSON/SARIF always carry the path (`taint_steps` / SARIF
    /// `codeFlows`); `--show-flows` additionally embeds it in the text
    /// observation for terminal reports.
    pub show_flows: bool,
    /// Precision profile: default (stable), recommended (stable + beta),
    /// or strict (all tiers, including hygiene and experimental).
    pub profile: crate::Profile,
    /// Output only code health and hygiene findings (e.g. function complexity).
    pub enable_hygiene: bool,
    /// Output only repository/corpus policy findings.
    pub(crate) enable_policy: bool,
    /// Maximum cyclomatic complexity ceiling before emitting function_complexity.
    pub max_complexity: Option<usize>,
    /// Exit with code 2 if the scan was incomplete, degraded, or had errors.
    pub fail_on_incomplete: bool,
    /// Destination path to write profiling/telemetry JSON.
    pub profile_output: Option<PathBuf>,
    /// Initialize tracing subscriber for spans and logs.
    pub trace: bool,
    /// Disable real-time progress bar and updates.
    pub no_progress: bool,
    /// Rule ids to suppress (`--disable-rule`, repeatable or comma-separated).
    pub disable_rules: Vec<String>,
    /// When non-empty, report only these rule ids (`--only`).
    pub only_rules: Vec<String>,
    /// Project config file (`--config`); defaults to `.frensense.toml` in cwd.
    pub config_path: Option<PathBuf>,
    /// Directory names to scan even though a default rule skips them
    /// (`--include-dir`, repeatable or comma-separated).
    pub include_dirs: Vec<String>,
    /// Scan without the default directory, size and minified-file
    /// exclusions (`--no-default-excludes`).
    pub no_default_excludes: bool,
}

impl CliOptions {
    pub(crate) fn hygiene_severity_filter(&self) -> Option<Severity> {
        if !self.severity_explicit
            && (self.enable_hygiene || self.profile == crate::Profile::Strict)
        {
            Some(Severity::Info)
        } else {
            self.severity_filter
        }
    }

    pub(crate) fn policy_severity_filter(&self) -> Option<Severity> {
        if self.enable_policy && !self.severity_explicit {
            Some(Severity::Info)
        } else {
            self.severity_filter
        }
    }
}

/// Parse CLI arguments into structured scan options.
pub fn parse_options(args: &[String]) -> std::result::Result<CliOptions, String> {
    let mut options = CliOptions {
        paths: Vec::new(),
        format: "text".to_string(),
        output_path: None,
        is_strict: false,
        severity_filter: Some(Severity::Warning),
        severity_explicit: false,
        language_filter: None,
        corpus_bundle_path: None,
        emit_baseline_path: None,
        compare_baseline_path: None,
        diff_only: false,
        explain: false,
        show_suppressed: false,
        explain_json_path: None,
        show_flows: false,
        profile: crate::Profile::Default,
        enable_hygiene: false,
        enable_policy: false,
        max_complexity: None,
        fail_on_incomplete: false,
        profile_output: None,
        trace: false,
        no_progress: false,
        disable_rules: Vec::new(),
        only_rules: Vec::new(),
        config_path: None,
        include_dirs: Vec::new(),
        no_default_excludes: false,
    };

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-o" | "--output" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.output_path = Some(PathBuf::from(val));
                i += 1;
            }
            "--json" => options.format = "json".to_string(),
            "--sarif" => options.format = "sarif".to_string(),
            "--github" | "--github-annotations" => {
                options.format = "github".to_string();
            }
            "-f" | "--format" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                match val.to_lowercase().as_str() {
                    "text" | "json" | "sarif" | "github" => {
                        options.format = val.to_lowercase();
                    }
                    other => {
                        return Err(format!(
                            "unknown format '{other}' (expected: text, json, sarif, github)"
                        ));
                    }
                }
                i += 1;
            }
            "--strict" => options.is_strict = true,
            "--diff-only" => options.diff_only = true,
            "--explain" => options.explain = true,
            "--show-suppressed" => options.show_suppressed = true,
            "--no-default-excludes" => options.no_default_excludes = true,
            "--include-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                for name in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    options.include_dirs.push(name.to_string());
                }
                i += 1;
            }
            "--disable-rule" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                for id in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    options.disable_rules.push(id.to_string());
                }
                i += 1;
            }
            "--only" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                for id in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    options.only_rules.push(id.to_string());
                }
                i += 1;
            }
            "--config" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.config_path = Some(PathBuf::from(val));
                i += 1;
            }
            "--explain-json" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.explain = true;
                options.explain_json_path = Some(PathBuf::from(val));
                i += 1;
            }
            "--show-flows" => options.show_flows = true,
            "--hygiene" => options.enable_hygiene = true,
            "--policy" => options.enable_policy = true,
            "--max-complexity" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                let n = val.parse::<usize>().map_err(|_| {
                    format!("invalid value for {arg}: '{val}' must be a positive integer")
                })?;
                options.max_complexity = Some(n);
                options.enable_hygiene = true;
                i += 1;
            }
            "--fail-on-incomplete" => options.fail_on_incomplete = true,
            "--trace" => options.trace = true,
            "--no-progress" => options.no_progress = true,
            "--profile-out" | "--profile-output" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.profile_output = Some(PathBuf::from(val));
                i += 1;
            }
            "-p" | "--profile" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                if val.ends_with(".json") {
                    options.profile_output = Some(PathBuf::from(val));
                } else {
                    options.profile = crate::Profile::parse(val)?;
                }
                i += 1;
            }
            "-s" | "--severity" => {
                let level = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.severity_filter = Some(crate::policy::severity_from_label(level)?);
                options.severity_explicit = true;
                i += 1;
            }
            "-l" | "--lang" | "--language" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.language_filter = Some(val.clone());
                i += 1;
            }
            "-b" | "--bundle" | "--corpus-bundle" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.corpus_bundle_path = Some(PathBuf::from(val));
                i += 1;
            }
            "--emit-baseline" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.emit_baseline_path = Some(val.clone());
                i += 1;
            }
            "--compare-baseline" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                options.compare_baseline_path = Some(val.clone());
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag: {other}"));
            }
            pos => {
                let p = PathBuf::from(pos);
                if p.exists() {
                    options.paths.push(p);
                } else {
                    return Err(format!(
                        "path '{pos}' does not exist - specify a valid file or directory"
                    ));
                }
            }
        }
        i += 1;
    }

    if options.paths.is_empty() {
        options.paths.push(PathBuf::from("."));
    }
    if options.enable_hygiene && options.enable_policy {
        return Err("--hygiene and --policy are mutually exclusive output modes".to_string());
    }

    // Project rule config: `[rules] disable = [...]` / `only = [...]`.
    // An explicit `--config` must exist; the implicit `.frensense.toml` is
    // optional and silently absent outside a configured project.
    let explicit = options.config_path.is_some();
    let config_path = options.config_path.clone().or_else(|| {
        let default = PathBuf::from(".frensense.toml");
        default.exists().then_some(default)
    });
    if let Some(path) = config_path {
        let (disable, only) = read_rule_config(&path).map_err(|e| {
            if explicit {
                e
            } else {
                format!("failed to read {}: {e}", path.display())
            }
        })?;
        options.disable_rules.extend(disable);
        options.only_rules.extend(only);
    }

    Ok(options)
}

/// All positional input paths: extracted from parsed options.
#[must_use]
pub fn get_input_paths(args: &[String]) -> Vec<PathBuf> {
    parse_options(args)
        .map(|opts| opts.paths)
        .unwrap_or_else(|_| vec![std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))])
}

#[cfg(test)]
#[path = "options/tests.rs"]
mod tests;
