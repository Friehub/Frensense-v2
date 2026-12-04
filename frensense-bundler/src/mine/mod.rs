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

use std::path::PathBuf;

mod leads;
mod synth;
#[cfg(test)]
mod tests;

pub use leads::{leads_from_bundle, parse_leads, Lead, LeadSource};
pub use synth::{accepted_facts_txt, mine, MinedLead, Report, Verdict};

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
                crate::output::outln!("{USAGE}");
                return 0;
            }
            "--json" => json = true,
            "--out" | "-o" => match it.next() {
                Some(v) => out_path = Some(PathBuf::from(v)),
                None => {
                    crate::output::errln!("Error: missing value for {arg}");
                    return 2;
                }
            },
            "--discover-sinks" => match it.next() {
                Some(v) => bundle_path = Some(PathBuf::from(v)),
                None => {
                    crate::output::errln!("Error: missing value for --discover-sinks");
                    return 2;
                }
            },
            other if other.starts_with('-') => {
                crate::output::errln!("Error: unknown flag: {other}");
                crate::output::errln!("{USAGE}");
                return 2;
            }
            other if leads_path.is_none() => leads_path = Some(PathBuf::from(other)),
            other => {
                crate::output::errln!("Error: unexpected argument: {other}");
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
                    crate::output::errln!("Error: {}: {e}", path.display());
                    return 1;
                }
            },
            Err(e) => {
                crate::output::errln!("Error: read {}: {e}", path.display());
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
                crate::output::errln!("Error: {e}");
                return 1;
            }
        }
    }
    if leads.is_empty() {
        crate::output::errln!(
            "Error: no leads (pass a leads file or --discover-sinks <bundle.frc>)"
        );
        crate::output::errln!("{USAGE}");
        return 2;
    }

    let report = mine(&leads);
    if json {
        crate::output::outln!("{}", report.to_json());
    } else {
        crate::output::outln!(
            "Mined {} lead(s): {} accepted, {} rejected, {} untested, {} already modelled, {} unusable",
            report.leads.len(),
            report.count(Verdict::Accepted),
            report.count(Verdict::Rejected),
            report.count(Verdict::Untested),
            report.count(Verdict::AlreadyModelled),
            report.count(Verdict::Unusable)
        );
        for lead in &report.leads {
            crate::output::outln!(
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
            crate::output::errln!("Error: write {}: {e}", path.display());
            return 1;
        }
        crate::output::outln!(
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
