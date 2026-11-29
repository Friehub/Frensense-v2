// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Mined candidates: library calls and fix-commit twins turned into corpus
//! pairs a machine writes, and then into facts only when the replay gate
//! accepts them.
//!
//! Writing paired corpus files by hand is slow; the knowledge a pair carries is
//! tiny (call, slots, class, scope) and the pair's only job is to prove the
//! verdict flips. So a lead states the call, this module synthesizes the twin
//! (`source -> call` for the positive, a constant for the negative), and the
//! same gate that judges a hand-written family judges the pair.
//!
//! What a synthetic pair proves is that *the engine alerts*, not that the call
//! is dangerous. That is why a lead must name a class and why an accepted fact
//! ships `provisional` (one witness, never `confirmed`) until a person approves
//! it: the false-accept rate is exactly the set of accepted leads a reviewer
//! later reverses, so the report keeps the accepted facts and their provenance
//! together.
//!
//! Lead sources:
//!
//! * `lead call=<name> [package=<pkg>] class=<class> [lang=python] [url=<link>]`
//!   - a library call from advisories, docs or a stub. The pair is synthesized.
//! * `pair positive=<file> negative=<file> class=<class>`
//!   - a fix-commit twin: the vulnerable file and its fixed sibling. No
//!     synthesis; the files are already the pair.
//! * `--discover-sinks <bundle.frc>`: every sink fact the bundle already ships
//!   becomes a lead for a pack-scoped re-teach, which is how a consumer pack's
//!   vocabulary is checked against the corpus that taught it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::{
    tables_from_exts_with_pack, FactTable, LearnedFactEntry,
};

use crate::extract::{
    alerts, extract_facts_with_tables, scan_variant, Family, FamilyMetadata, LearnedFact,
};

/// Where a lead came from, for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeadSource {
    /// A library call named in an advisory, docs or a stub.
    Call,
    /// A vulnerable/fixed file pair (a fix commit's twin).
    Pair,
    /// A sink the bundle already ships (`--discover-sinks`).
    Bundle,
}

impl LeadSource {
    fn label(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Pair => "pair",
            Self::Bundle => "bundle",
        }
    }
}

/// One mined candidate.
#[derive(Debug, Clone)]
pub struct Lead {
    pub source: LeadSource,
    /// Call name (`acme_web.query_param`), for `Call`/`Bundle` leads.
    pub call: String,
    pub package: Option<String>,
    /// The class a reviewer attached. Required: a synthetic pair without a
    /// label proves nothing reportable.
    pub class: Option<String>,
    pub language: Option<String>,
    pub url: Option<String>,
    /// `pair` leads: the two files.
    pub positive: Option<PathBuf>,
    pub negative: Option<PathBuf>,
}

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
    fn label(self) -> &'static str {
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

/// Parse a leads file. Blank lines and `#` comments are skipped.
///
/// Errors name the line: a lead that silently disappears is a candidate nobody
/// reviews.
pub fn parse_leads(text: &str) -> Result<Vec<Lead>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let kind = kind.to_ascii_lowercase();
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for field in parts {
            let Some((key, value)) = field.split_once('=') else {
                return Err(format!(
                    "line {line_no}: expected `key=value`, found `{field}`"
                ));
            };
            fields.insert(key.to_ascii_lowercase(), value.to_string());
        }
        let take = |key: &str| fields.get(key).cloned();
        let lead = match kind.as_str() {
            "lead" | "call" => Lead {
                source: LeadSource::Call,
                call: take("call").ok_or_else(|| format!("line {line_no}: missing `call=`"))?,
                package: take("package"),
                class: take("class"),
                language: take("lang").or_else(|| take("language")),
                url: take("url"),
                positive: None,
                negative: None,
            },
            "pair" | "fix" => Lead {
                source: LeadSource::Pair,
                call: take("call").unwrap_or_default(),
                package: take("package"),
                class: take("class"),
                language: take("lang").or_else(|| take("language")),
                url: take("url"),
                positive: Some(PathBuf::from(
                    take("positive")
                        .ok_or_else(|| format!("line {line_no}: missing `positive=`"))?,
                )),
                negative: Some(PathBuf::from(
                    take("negative")
                        .ok_or_else(|| format!("line {line_no}: missing `negative=`"))?,
                )),
            },
            other => {
                return Err(format!(
                    "line {line_no}: unknown lead kind `{other}` (lead, pair)"
                ))
            }
        };
        out.push(lead);
    }
    Ok(out)
}

/// Turn every sink a bundle ships into a lead.
///
/// Re-teaching what a pack already knows is how the corpus and the pack
/// disagree loudly: an accepted lead means the corpus can prove it, a rejected
/// one means the shipped fact's shape does not reproduce.
#[must_use]
pub fn leads_from_bundle(loaded: &crate::format::LoadedBundle) -> Vec<Lead> {
    let mut out = Vec::new();
    let mut seen: std::collections::BTreeSet<(String, Option<String>)> = Default::default();
    for entry in &loaded.learned_facts {
        let (call, package) = match entry {
            LearnedFactEntry::Sink { call, package, .. }
            | LearnedFactEntry::LanguageSinkSlots { call, package, .. } => {
                (call.clone(), package.clone())
            }
            // Older/neutral sinks carry no package scope of their own.
            LearnedFactEntry::LanguageSink { call, .. } => (call.clone(), None),
            _ => continue,
        };
        if seen.insert((call.clone(), package.clone())) {
            out.push(Lead {
                source: LeadSource::Bundle,
                call,
                package,
                class: None,
                language: None,
                url: None,
                positive: None,
                negative: None,
            });
        }
    }
    out
}

/// Tables for a synthesized/extracted pair: every language, plus the default
/// pack, so a lead in any supported language is judged under the vocabulary a
/// consumer actually scans with.
fn all_ext_tables() -> (TaintConfig, FactTable) {
    let all_extensions: Vec<&str> = frensense_lang::all_specs()
        .flat_map(|s| s.extensions().iter().copied())
        .collect();
    tables_from_exts_with_pack(
        all_extensions,
        crate::format::default_pack().learned_facts.as_slice(),
    )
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
        let ext_of = |p: &Path| {
            p.extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_string()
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

/// CLI: `frensense-bundler mine <leads.txt> [--out facts.txt] [--json]
/// [--discover-sinks <bundle.frc>]`.
pub fn cli(args: &[String]) -> i32 {
    let mut leads_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut bundle_path: Option<PathBuf> = None;
    let mut json = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return 0;
            }
            "--json" => json = true,
            "--out" | "-o" => match it.next() {
                Some(v) => out_path = Some(PathBuf::from(v)),
                None => {
                    eprintln!("Error: missing value for {arg}");
                    return 2;
                }
            },
            "--discover-sinks" => match it.next() {
                Some(v) => bundle_path = Some(PathBuf::from(v)),
                None => {
                    eprintln!("Error: missing value for --discover-sinks");
                    return 2;
                }
            },
            other if other.starts_with('-') => {
                eprintln!("Error: unknown flag: {other}");
                eprintln!("{USAGE}");
                return 2;
            }
            other if leads_path.is_none() => leads_path = Some(PathBuf::from(other)),
            other => {
                eprintln!("Error: unexpected argument: {other}");
                return 2;
            }
        }
    }
    let mut leads = Vec::new();
    if let Some(path) = &leads_path {
        match std::fs::read_to_string(path) {
            Ok(text) => match parse_leads(&text) {
                Ok(parsed) => leads.extend(parsed),
                Err(e) => {
                    eprintln!("Error: {}: {e}", path.display());
                    return 1;
                }
            },
            Err(e) => {
                eprintln!("Error: read {}: {e}", path.display());
                return 1;
            }
        }
    }
    if let Some(path) = &bundle_path {
        match std::fs::read(path)
            .map_err(|e| format!("read {}: {e}", path.display()))
            .and_then(|bytes| crate::format::load_bundle(&bytes))
        {
            Ok(loaded) => leads.extend(leads_from_bundle(&loaded)),
            Err(e) => {
                eprintln!("Error: {e}");
                return 1;
            }
        }
    }
    if leads.is_empty() {
        eprintln!("Error: no leads (pass a leads file or --discover-sinks <bundle.frc>)");
        eprintln!("{USAGE}");
        return 2;
    }

    let report = mine(&leads);
    if json {
        println!("{}", report.to_json());
    } else {
        println!(
            "Mined {} lead(s): {} accepted, {} rejected, {} untested, {} already modelled, {} unusable",
            report.leads.len(),
            report.count(Verdict::Accepted),
            report.count(Verdict::Rejected),
            report.count(Verdict::Untested),
            report.count(Verdict::AlreadyModelled),
            report.count(Verdict::Unusable)
        );
        for lead in &report.leads {
            println!(
                "  {} `{}`: {} ({})",
                lead.verdict.label(),
                lead.lead.call,
                lead.reason.as_deref().unwrap_or("published by the gate"),
                lead.lead.source.label()
            );
        }
    }
    if let Some(path) = &out_path {
        let text = accepted_facts_txt(&report);
        if let Err(e) = std::fs::write(path, text) {
            eprintln!("Error: write {}: {e}", path.display());
            return 1;
        }
        println!(
            "Wrote {} accepted fact line(s) to {}",
            report
                .leads
                .iter()
                .filter(|l| l.verdict == Verdict::Accepted)
                .map(|l| l.facts.len())
                .sum::<usize>(),
            path.display()
        );
    }
    0
}

const USAGE: &str = "\
Usage: frensense-bundler mine <leads.txt> [--out facts.txt] [--json]
       frensense-bundler mine --discover-sinks <bundle.frc> [--out facts.txt]

Turns mined calls (and fix-commit twins) into synthesized corpus pairs and
gates them exactly like a hand-written family. Accepted facts are provisional
until a person reviews them.

Leads file, one per line:
  lead call=acme_web.query_param package=acme_web class=inj.sql lang=python url=<link>
  pair positive=<vuln file> negative=<fixed file> class=inj.sql

`--out` writes the accepted facts as declarative `facts.txt` lines.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_lead_parses_with_its_provenance() {
        let leads = parse_leads(
            "# ad advisory\n\
             lead call=acme_web.query_param package=acme_web class=inj.sql lang=python url=https://a/1\n\
             pair positive=v.py negative=f.py class=inj.cmd\n",
        )
        .unwrap();
        assert_eq!(leads.len(), 2);
        assert_eq!(leads[0].call, "acme_web.query_param");
        assert_eq!(leads[0].class.as_deref(), Some("inj.sql"));
        assert_eq!(leads[0].language.as_deref(), Some("python"));
        assert_eq!(leads[1].source, LeadSource::Pair);
        assert_eq!(leads[1].positive.as_deref(), Some(Path::new("v.py")));
    }

    #[test]
    fn a_call_without_a_class_is_untested_not_accepted() {
        let leads =
            parse_leads("lead call=acme_web.query_param package=acme_web lang=python\n").unwrap();
        let report = mine(&leads);
        assert_eq!(report.leads[0].verdict, Verdict::Untested);
        assert!(report.leads[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("no `class=`"));
    }

    #[test]
    fn a_synthesized_pair_publishes_a_provisional_sink() {
        let leads = parse_leads(
            "lead call=acme_web.query_param package=acme_web class=inj.sql lang=python\n",
        )
        .unwrap();
        let report = mine(&leads);
        let mined = &report.leads[0];
        assert_eq!(
            mined.verdict,
            Verdict::Accepted,
            "the gate must accept the source->call pair: {:?}",
            mined.reason
        );
        assert!(
            mined.facts.iter().any(|f| f.status != "confirmed"),
            "a synthetic pair is one witness, so it ships provisional: {:?}",
            mined.facts
        );
        let txt = accepted_facts_txt(&report);
        let declared = crate::extract::facts_file::parse(&txt).unwrap();
        assert!(
            matches!(
                &declared[0].candidate,
                crate::extract::Candidate::Sink { call, .. } if call == "query_param"
            ),
            "the accepted fact must round-trip as a declaration: {txt}"
        );
    }

    #[test]
    fn a_call_the_pack_already_models_is_not_re_taught() {
        let leads = parse_leads("lead call=os.system class=inj.cmd lang=python\n").unwrap();
        let report = mine(&leads);
        assert_eq!(report.leads[0].verdict, Verdict::AlreadyModelled);
        assert!(report.provisional().is_empty());
    }

    #[test]
    fn a_pair_lead_reads_the_two_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let vuln = dir.path().join("v.py");
        let fixed = dir.path().join("f.py");
        std::fs::write(
            &vuln,
            "# [frensense]\n# cwe: CWE-78\n# class: inj.cmd\nimport os\ndef h(request):\n    os.system('echo ' + request.args.get('q'))\n",
        )
        .unwrap();
        std::fs::write(
            &fixed,
            "import os\ndef h(request):\n    os.system('echo safe')\n",
        )
        .unwrap();
        let lead = Lead {
            source: LeadSource::Pair,
            call: "shell_exec".to_string(),
            package: None,
            class: Some("inj.cmd".to_string()),
            language: None,
            url: None,
            positive: Some(vuln),
            negative: Some(fixed),
        };
        let report = mine(&[lead]);
        assert_eq!(
            report.leads[0].verdict,
            Verdict::AlreadyModelled,
            "a fix-commit twin that already separates proves the pack models it: {:?}",
            report.leads[0].reason
        );
    }
}
