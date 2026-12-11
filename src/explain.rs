// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! `--explain`: why the engine stayed silent - the "engine limitation" map.
//!
//! Collected under `--explain` so users can see *where* analysis stopped.
//! The reporting policy (which findings become advisories, and the
//! severity/confidence floor) lives in [`crate::policy`].

use crate::policy::reports_finding;
use frensense_engine::analysis::taint::engine::BackwardVerdict;
use frensense_engine::graph::svfg::ArgSlot;
use frensense_engine::scan::{LocatedCutSite, LocatedFinding};

/// How a sink argument slot reads to a person: a method call's receiver is
/// named, and an argument shows its zero-based position.
#[must_use]
pub(crate) fn slot_label(slot: ArgSlot) -> String {
    match slot {
        ArgSlot::Receiver => "receiver".to_string(),
        ArgSlot::Arg(index) => format!("arg {index}"),
        // `ArgSlot` is `#[non_exhaustive]`: a future operand kind gets a name
        // before it gets a number.
        _ => "unknown operand".to_string(),
    }
}

/// A finding's one-line flow summary: `` `src` flows to `sink` (slot) ``, with
/// the slot named by [`slot_label`] rather than printed. A method call's
/// receiver is stored as `usize::MAX`, so formatting the raw number put
/// "flows to `Open` (argument 18446744073709551615)" into a report.
#[must_use]
pub(crate) fn flow_summary(src: &str, sink: &str, slot: ArgSlot) -> String {
    format!("`{src}` flows to `{sink}` ({}).", slot_label(slot))
}

/// One bundle sanitizer fact that suppressed a flow, as shown by
/// `--show-suppressed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressedFact {
    /// Sanitizing call name the walk met.
    pub call: String,
    /// Classes the fact was proven for (empty = legacy universal).
    pub classes: Vec<String>,
}

impl SuppressedFact {
    /// One-line audit form: `X (class Z)`.
    #[must_use]
    pub fn describe(&self) -> String {
        let class = if self.classes.is_empty() {
            "all classes (legacy unscoped)".to_string()
        } else {
            self.classes.join(", ")
        };
        format!("{} (class {class})", self.call)
    }
}

/// One explored sink argument that did NOT become an advisory, with the
/// reason the engine stayed silent. Collected under `--explain` so users
/// can see *where* analysis stopped - the "engine limitation" map.
///
/// `#[non_exhaustive]`: an evolving diagnostic DTO; new fields are minor
/// releases.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ExplainRecord {
    pub file: String,
    pub line: u32,
    pub sink: String,
    pub arg_slot: ArgSlot,
    /// Short verdict label: `"no-source"`, `"sanitized"`, `"unknown"`, or
    /// `"safe-channel"` (vulnerable flow into a non-dangerous slot).
    pub verdict: String,
    /// Distinct silent stop sites hit during the walk (`"guard"`,
    /// `"value-const"`, `"sanitizer"`, `"unresolvable"`); empty when the
    /// walk simply exhausted its predecessors without a source.
    pub cut_reasons: Vec<&'static str>,
    /// Human summary of why nothing was reported.
    pub reason: String,
    /// The source access path, when the walk did reach one (e.g. a
    /// `Vulnerable` flow into a safe channel).
    pub source_desc: Option<String>,
    /// Function holding the sink call.
    pub function: String,
    /// Where the walk met a value it could not resolve (the actionable half
    /// of the `unresolvable` reason): callee, parameter or global, with its
    /// file and line.
    pub cut_sites: Vec<LocatedCutSite>,
    /// Bundle sanitizer facts that suppressed this flow, with provenance.
    pub suppressed_by: Vec<SuppressedFact>,
}

impl ExplainRecord {
    /// Machine-readable form, for `--explain-json` and downstream tooling.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "sink": self.sink,
            "arg_slot": self.arg_slot.index(),
            "arg": slot_label(self.arg_slot),
            "verdict": self.verdict,
            "cut_reasons": self.cut_reasons,
            "reason": self.reason,
            "source": self.source_desc,
            "cut_sites": self.cut_sites.iter().map(|c| serde_json::json!({
                "kind": c.kind,
                "function": c.function,
                "detail": c.detail,
                "file": c.file,
                "line": c.line,
            })).collect::<Vec<_>>(),
            "suppressed_by": self.suppressed_by.iter().map(|s| serde_json::json!({
                "sanitizer": s.call,
                "classes": s.classes,
            })).collect::<Vec<_>>(),
        })
    }
}

fn verdict_label(v: &BackwardVerdict) -> &'static str {
    match v {
        BackwardVerdict::Vulnerable => "vulnerable",
        BackwardVerdict::Sanitized => "sanitized",
        BackwardVerdict::Unknown => "unknown",
        // The walk found no definition feeding the argument. That is a
        // statement about the walk, not a claim that the code is safe.
        BackwardVerdict::Clean => "no-source",
    }
}

fn cut_summary(cuts: &[&'static str]) -> String {
    if cuts.is_empty() {
        return "no attacker source reached the sink; the backward walk exhausted its predecessors (flow died or was never tainted)".to_string();
    }
    let names: Vec<&str> = cuts
        .iter()
        .map(|c| match *c {
            "guard" => "a validating guard dominated the use",
            "value-const" => "the value folded to an attacker-independent constant",
            "sanitizer" => "a sanitizer transformed the value",
            "unresolvable" => "the flow hit a value the engine cannot resolve",
            other => other,
        })
        .collect();
    names.join("; ")
}

/// Build an [`ExplainRecord`] for a located finding that will not be
/// reported. Returns `None` for findings that *are* reported (callers
/// should only pass silent ones).
#[must_use]
pub fn explain_silent(loc: &LocatedFinding) -> Option<ExplainRecord> {
    if reports_finding(&loc.finding) {
        return None;
    }
    let f = &loc.finding;
    let (verdict, reason) = if f.verdict == BackwardVerdict::Vulnerable && f.alert.is_some() {
        // Vulnerable on a dangerous slot, but the sink resolves to a
        // fallback rule card: it names no vulnerability class, so the
        // reporting policy drops it (nothing to fix, suppress or trend).
        (
            "unclassified".to_string(),
            format!(
                "taint reaches `{}` but the sink names no vulnerability class, so no advisory is reported",
                f.sink
            ),
        )
    } else if f.verdict == BackwardVerdict::Vulnerable {
        // Vulnerable but alert is None: the flow landed in a safe channel.
        (
            "safe-channel".to_string(),
            format!(
                "taint reaches `{}` but its {} is a safe (non-injection) channel",
                f.sink,
                slot_label(f.arg_slot)
            ),
        )
    } else {
        (
            verdict_label(&f.verdict).to_string(),
            cut_summary(&f.cut_reasons),
        )
    };
    // A flow that ended without a source may have crossed library calls the
    // engine has no model for: name them, since a missing source or
    // propagation entry for one of them is the usual reason for silence.
    let passed: Vec<String> = loc
        .cut_sites
        .iter()
        .filter(|c| c.kind == "passed-through")
        .map(|c| format!("`{}`", c.detail))
        .collect();
    let reason = if passed.is_empty() || f.verdict == BackwardVerdict::Vulnerable {
        reason
    } else {
        format!(
            "{reason}; the walk assumed {} carries its arguments into the result - if one of them is where request data enters, no source is modelled for it",
            passed.join(", ")
        )
    };
    let suppressed_by: Vec<SuppressedFact> = f
        .suppressions
        .iter()
        .map(|s| SuppressedFact {
            call: s.call.clone(),
            classes: s.classes.clone(),
        })
        .collect();
    let reason = if suppressed_by.is_empty() {
        reason
    } else {
        format!(
            "{reason}; suppressed by bundle sanitizer {}",
            suppressed_by
                .iter()
                .map(SuppressedFact::describe)
                .collect::<Vec<_>>()
                .join("; ")
        )
    };
    Some(ExplainRecord {
        file: loc.file.clone(),
        line: loc.line,
        sink: f.sink.clone(),
        arg_slot: f.arg_slot,
        verdict,
        cut_reasons: f.cut_reasons.clone(),
        reason,
        source_desc: f.source_desc.clone(),
        function: f.function.clone(),
        cut_sites: loc.cut_sites.clone(),
        suppressed_by,
    })
}

/// Build the `--show-suppressed` record for a finding whose flow was silenced
/// by a bundle sanitizer fact. Returns `None` for findings with no such fact,
/// so the switch never adds ordinary silent-sink noise.
#[must_use]
pub fn explain_suppressed(loc: &LocatedFinding) -> Option<ExplainRecord> {
    if loc.finding.suppressions.is_empty() {
        return None;
    }
    explain_silent(loc)
}

#[cfg(test)]
mod explain_tests {
    use super::*;
    use frensense_engine::analysis::forward::SinkAlert;
    use frensense_engine::analysis::taint::engine::{FindingClass, SinkFinding};
    use frensense_engine::analysis::taint::path::TaintPath;
    use frensense_engine::analysis::taint::role::SinkRole;

    fn loc(
        verdict: BackwardVerdict,
        alert: Option<SinkAlert>,
        cuts: Vec<&'static str>,
    ) -> LocatedFinding {
        LocatedFinding {
            finding: SinkFinding::builder()
                .function("handler")
                .sink("exec")
                .arg_slot(ArgSlot::Arg(0))
                .alert(alert)
                .verdict(verdict)
                .finding_class(FindingClass::Injection)
                .role(SinkRole::Execution)
                // A class the sink names: unlabeled Execution resolves to the
                // generic card and would never be reported.
                .label(Some("command".to_string()))
                .path(TaintPath::default())
                .cut_reasons(cuts)
                .build(),
            file: "app.py".to_string(),
            line: 42,
            column: 1,
            cut_sites: Vec::new(),
        }
    }

    #[test]
    fn the_flow_summary_never_prints_the_receiver_sentinel() {
        assert_eq!(
            flow_summary(
                "body",
                "setAttribute",
                ArgSlot::Receiver
            ),
            "`body` flows to `setAttribute` (receiver)."
        );
        assert_eq!(
            flow_summary("p", "execute", ArgSlot::Arg(1)),
            "`p` flows to `execute` (arg 1)."
        );
    }

    #[test]
    fn the_json_slot_is_null_for_a_receiver() {
        let mut finding = loc(BackwardVerdict::Vulnerable, None, Vec::new());
        finding.finding.arg_slot = ArgSlot::Receiver;
        let record = explain_silent(&finding).expect("a finding is explained");
        let json = record.to_json();
        assert!(json["arg_slot"].is_null(), "a receiver has no slot number");
        assert_eq!(json["arg"], "receiver");
    }

    #[test]
    fn the_receiver_slot_reads_as_receiver() {
        assert_eq!(slot_label(ArgSlot::Arg(0)), "arg 0");
        assert_eq!(slot_label(ArgSlot::Receiver), "receiver");
        // The JSON carries both the raw slot and the label.
        let record = explain_silent(&loc(BackwardVerdict::Clean, None, vec!["value-const"]))
            .expect("a silent finding is explained");
        let json = record.to_json();
        assert_eq!(json["arg"], "arg 0");
    }

    #[test]
    fn vulnerable_with_alert_is_not_explained() {
        let alert = Some(SinkAlert {
            sink: "exec".to_string(),
            slot: 0,
            function: "handler".to_string(),
            class: FindingClass::Injection,
        });
        let l = loc(BackwardVerdict::Vulnerable, alert, Vec::new());
        assert!(explain_silent(&l).is_none());
    }

    #[test]
    fn unclassified_vulnerable_sink_is_explained() {
        let mut l = loc(
            BackwardVerdict::Vulnerable,
            Some(SinkAlert {
                sink: "exec".to_string(),
                slot: 0,
                function: "handler".to_string(),
                class: FindingClass::Injection,
            }),
            Vec::new(),
        );
        l.finding.label = None;
        let rec = explain_silent(&l).expect("record");
        assert_eq!(rec.verdict, "unclassified");
        assert!(
            rec.reason.contains("names no vulnerability class"),
            "{}",
            rec.reason
        );
    }

    #[test]
    fn vulnerable_without_alert_is_safe_channel() {
        let l = loc(BackwardVerdict::Vulnerable, None, Vec::new());
        let rec = explain_silent(&l).expect("record");
        assert_eq!(rec.verdict, "safe-channel");
        assert!(rec.reason.contains("safe"));
    }

    #[test]
    fn no_source_with_cuts_reports_reason() {
        let l = loc(BackwardVerdict::Clean, None, vec!["guard"]);
        let rec = explain_silent(&l).expect("record");
        assert_eq!(rec.verdict, "no-source");
        assert!(rec.reason.contains("guard"));
    }

    #[test]
    fn no_source_without_cuts_reports_exhausted() {
        let l = loc(BackwardVerdict::Clean, None, Vec::new());
        let rec = explain_silent(&l).expect("record");
        assert!(rec.reason.contains("exhausted"));
    }

    #[test]
    fn sanitized_verdict_label() {
        let l = loc(BackwardVerdict::Sanitized, None, vec!["sanitizer"]);
        let rec = explain_silent(&l).expect("record");
        assert_eq!(rec.verdict, "sanitized");
    }

    #[test]
    fn unknown_record_carries_its_stop_sites_in_json() {
        let mut l = loc(BackwardVerdict::Unknown, None, vec!["unresolvable"]);
        l.cut_sites = vec![LocatedCutSite {
            kind: "external-call",
            function: "handler".into(),
            detail: "os.path.join".into(),
            file: "app.py".into(),
            line: 40,
        }];
        let rec = explain_silent(&l).expect("record");
        let j = rec.to_json();
        assert_eq!(j["function"], "handler");
        assert_eq!(j["cut_sites"][0]["kind"], "external-call");
        assert_eq!(j["cut_sites"][0]["detail"], "os.path.join");
        assert_eq!(j["cut_sites"][0]["line"], 40);
    }
}
