// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Synthesis and the gate: turn a lead into a corpus pair, then keep only the
//! facts the same gate that judges a hand-written family accepts.

use std::collections::BTreeMap;
use std::path::Path;

use frensense_engine::analysis::taint::facts::LearnedFactEntry;

use crate::extract::{
    alerts, extract_facts_with_tables, scan_variant, Family, FamilyMetadata, LearnedFact,
};

use super::leads::{all_ext_tables, Lead, LeadSource};

/// What happened to one lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The gate published at least one fact; provisional until a human agrees.
    Accepted,
    /// The gate rejected it: the pair does not separate.
    Rejected,
    /// No class, so the pair cannot be reported even if it separates.
    Untested,
    /// The engine already models the call; nothing to learn.
    AlreadyModelled,
    /// The lead could not be turned into a pair (unreadable files, no source).
    Unusable,
}

impl Verdict {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Untested => "untested",
            Self::AlreadyModelled => "already-modelled",
            Self::Unusable => "unusable",
        }
    }
}

/// One lead's outcome, with the facts it produced.
#[derive(Debug, Clone)]
pub struct MinedLead {
    pub lead: Lead,
    pub verdict: Verdict,
    pub reason: Option<String>,
    pub facts: Vec<LearnedFact>,
}

/// A mining run.
#[derive(Debug, Default)]
pub struct Report {
    pub leads: Vec<MinedLead>,
}

impl Report {
    #[must_use]
    pub fn count(&self, verdict: Verdict) -> usize {
        self.leads.iter().filter(|l| l.verdict == verdict).count()
    }

    /// Accepted facts whose status a reviewer still has to confirm.
    ///
    /// The number to publish is the *reversal* rate, which only a review can
    /// measure; the report names what was accepted so the review has a list.
    #[must_use]
    pub fn provisional(&self) -> Vec<&LearnedFact> {
        self.leads
            .iter()
            .filter(|l| l.verdict == Verdict::Accepted)
            .flat_map(|l| l.facts.iter())
            .filter(|f| f.status != "confirmed")
            .collect()
    }

    /// JSON summary, for a CI artifact or a review queue.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for v in [
            Verdict::Accepted,
            Verdict::Rejected,
            Verdict::Untested,
            Verdict::AlreadyModelled,
            Verdict::Unusable,
        ] {
            counts.insert(v.label(), self.count(v));
        }
        let leads: Vec<serde_json::Value> = self
            .leads
            .iter()
            .map(|l| {
                serde_json::json!({
                    "source": l.lead.source.label(),
                    "call": l.lead.call,
                    "package": l.lead.package,
                    "class": l.lead.class,
                    "language": l.lead.language,
                    "url": l.lead.url,
                    "verdict": l.verdict.label(),
                    "reason": l.reason,
                    "facts": l.facts.iter().map(|f| f.entry.finding_identities()).flatten().collect::<Vec<_>>(),
                })
            })
            .collect();
        serde_json::json!({ "counts": counts, "leads": leads }).to_string()
    }
}

/// The synthesized pair for a call lead: tainted input into the call, and the
/// same call with a constant.
///
/// `None` when the language has no template: a pair in a language this module
/// cannot write would be guessed, and a guessed pair is a guessed verdict.
fn synthesize(lead: &Lead) -> Option<(String, String, String, String)> {
    let lang = lead
        .language
        .clone()
        .unwrap_or_else(|| "python".to_string())
        .to_ascii_lowercase();
    let call = lead.call.clone();
    let class = lead.class.clone().unwrap_or_default();
    // Python/JS module attribute calls need their module imported for the
    // engine's package resolution; the lead names it (`package=`).
    let import = |kw: &str| -> String {
        match (&lead.package, kw) {
            (Some(pkg), "py") => format!("import {pkg}\n"),
            (Some(pkg), _) => format!("import * as {pkg} from '{pkg}';\n"),
            (None, _) => String::new(),
        }
    };
    let (ext, positive, negative) = match lang.as_str() {
        "python" | "py" => (
            "py",
            format!(
                "# [frensense]\n# cwe: CWE-000\n# class: {class}\n{}{}",
                import("py"),
                format!("def h(request):\n    t = request.args.get('q')\n    return {call}(t)\n")
            ),
            format!(
                "{}{}",
                import("py"),
                format!("def h():\n    return {call}('safe')\n")
            ),
        ),
        "javascript" | "js" | "typescript" | "ts" => (
            "js",
            format!(
                "// [frensense]\n// cwe: CWE-000\n// class: {class}\n{}{}",
                import("js"),
                format!("function h(req) {{\n  const t = req.query.q;\n  return {call}(t);\n}}\n")
            ),
            format!(
                "{}{}",
                import("js"),
                format!("function h() {{\n  return {call}('safe');\n}}\n")
            ),
        ),
        _ => return None,
    };
    Some((ext.to_string(), positive, negative, class))
}

/// Build the family a lead is gated as.
fn family_for(lead: &Lead, id: &str) -> Option<Family> {
    if lead.source == LeadSource::Pair {
        let (pos, neg) = (lead.positive.as_ref()?, lead.negative.as_ref()?);
        // The registry key, so a mined pair can be an Angular template as
        // well as a `.py`/`.ts` file.
        let ext_of = |p: &Path| {
            crate::extract::family::registry_ext(p)
                .map(str::to_string)
                .or_else(|| p.extension().and_then(|e| e.to_str()).map(str::to_string))
                .unwrap_or_default()
        };
        let positive = std::fs::read_to_string(pos).ok()?;
        let negative = std::fs::read_to_string(neg).ok()?;
        let mut metadata = FamilyMetadata::default();
        metadata.class = lead.class.clone();
        metadata.observation = Some(format!("Mined twin for `{}`", pos.display()));
        return Some(Family {
            id: id.to_string(),
            positives: vec![(
                pos.file_name()?.to_string_lossy().to_string(),
                positive,
                ext_of(pos),
            )],
            negatives: vec![(
                neg.file_name()?.to_string_lossy().to_string(),
                negative,
                ext_of(neg),
            )],
            declared_check_call: None,
            metadata,
        });
    }
    let (ext, positive, negative, class) = synthesize(lead)?;
    let mut metadata = FamilyMetadata::default();
    metadata.class = if class.is_empty() { None } else { Some(class) };
    metadata.observation = Some(format!(
        "Synthesized pair: `{}` receives a request value",
        lead.call
    ));
    Some(Family {
        id: id.to_string(),
        positives: vec![(format!("{id}_positive.{ext}"), positive, ext.clone())],
        negatives: vec![(format!("{id}_negative.{ext}"), negative, ext)],
        declared_check_call: None,
        metadata,
    })
}

/// Run the gate on every lead. Publication is the gate's decision; this only
/// builds the pair and reads the verdict.
#[must_use]
pub fn mine(leads: &[Lead]) -> Report {
    let (config, table) = all_ext_tables();
    let mut report = Report::default();
    for (i, lead) in leads.iter().enumerate() {
        let id = if lead.call.is_empty() {
            format!("mined_{i}")
        } else {
            format!("mined_{}", lead.call.replace('.', "_"))
        };
        // A call the engine already models needs no pair: the fact exists, and
        // a synthetic pair cannot say anything about its slots that the
        // shipped table does not.
        if lead.source != LeadSource::Pair {
            let seg = lead.call.rsplit('.').next().unwrap_or(&lead.call);
            if table.sink_signature(seg).is_some() {
                report.leads.push(MinedLead {
                    lead: lead.clone(),
                    verdict: Verdict::AlreadyModelled,
                    reason: Some(format!("`{seg}` is already a sink in the pack")),
                    facts: Vec::new(),
                });
                continue;
            }
        }
        let Some(family) = family_for(lead, &id) else {
            report.leads.push(MinedLead {
                lead: lead.clone(),
                verdict: Verdict::Unusable,
                reason: Some("no pair could be built for this lead".to_string()),
                facts: Vec::new(),
            });
            continue;
        };
        // A pair that already separates needs no fact: the pack models the
        // call, and re-teaching it would only add a second witness of the same
        // knowledge.
        if alerts(&scan_variant(&family.positives, &config, &table))
            && !alerts(&scan_variant(&family.negatives, &config, &table))
        {
            report.leads.push(MinedLead {
                lead: lead.clone(),
                verdict: Verdict::AlreadyModelled,
                reason: Some("the pair already separates under the pack".to_string()),
                facts: Vec::new(),
            });
            continue;
        }
        if lead.class.is_none() {
            report.leads.push(MinedLead {
                lead: lead.clone(),
                verdict: Verdict::Untested,
                reason: Some(
                    "no `class=`: a synthetic pair proves the engine alerts, not that the call \
                     is dangerous"
                        .to_string(),
                ),
                facts: Vec::new(),
            });
            continue;
        }
        let (_, published) = extract_facts_with_tables(&[family], &config, &table);
        // Only facts about the lead's own call count: a pair can also teach a
        // sanitizer or a policy, and those are not what the lead claimed.
        let seg = lead.call.rsplit('.').next().unwrap_or(&lead.call);
        let facts: Vec<LearnedFact> = published
            .into_iter()
            .filter(|f| match &f.entry {
                LearnedFactEntry::Sink { call, .. }
                | LearnedFactEntry::LanguageSink { call, .. }
                | LearnedFactEntry::LanguageSinkSlots { call, .. } => {
                    lead.call.is_empty() || call == seg || call == &lead.call
                }
                _ => false,
            })
            .collect();
        let verdict = if facts.is_empty() {
            Verdict::Rejected
        } else {
            Verdict::Accepted
        };
        report.leads.push(MinedLead {
            lead: lead.clone(),
            verdict,
            reason: (verdict == Verdict::Rejected)
                .then(|| "the pair does not separate under any candidate fact".to_string()),
            facts,
        });
    }
    report
}

/// Render accepted facts as `facts.txt` lines (the declarative format from
/// [`crate::extract::facts_file`]), so a mined fact becomes a reviewable
/// declaration that the build re-verifies.
///
/// The family ids are placeholders: a declaration only publishes when a corpus
/// family proves it, so each line has to be pointed at the family that holds
/// the twin. The header says so, because a declaration nobody repoints is a
/// line the build silently ignores.
#[must_use]
pub fn accepted_facts_txt(report: &Report) -> String {
    let mut out = String::from(
        "# Mined provisional facts. Replace each <family> with the corpus family that proves\n\
         # the line, then re-run the build: the replay gate still decides.\n",
    );
    for lead in report
        .leads
        .iter()
        .filter(|l| l.verdict == Verdict::Accepted)
    {
        for fact in &lead.facts {
            match &fact.entry {
                LearnedFactEntry::Sink {
                    call,
                    package,
                    dangerous_args,
                    ..
                }
                | LearnedFactEntry::LanguageSinkSlots {
                    call,
                    package,
                    dangerous_args,
                    ..
                } => {
                    let family = fact.family.clone().unwrap_or_default();
                    let args = dangerous_args
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    out.push_str(&format!(
                        "sink family={family} call={call} class={}{}",
                        lead.lead.class.clone().unwrap_or_default(),
                        package
                            .as_ref()
                            .map(|p| format!(" package={p}"))
                            .unwrap_or_default()
                    ));
                    if !args.is_empty() {
                        out.push_str(&format!(" args={args}"));
                    }
                    if let Some(url) = &lead.lead.url {
                        out.push_str(&format!(" url={url}"));
                    }
                    out.push('\n');
                }
                _ => {}
            }
        }
    }
    out
}
