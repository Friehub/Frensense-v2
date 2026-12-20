// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use crate::builder::build_facts_bundle_with_trust;
use crate::fact_extract::LearnedFact;
use crate::format::{load_bundle, BundleTrust};
use frensense_engine::analysis::taint::facts::LearnedFactEntry;
use std::path::Path;

fn format_entry_tag(entry: &LearnedFactEntry) -> String {
    match entry {
        LearnedFactEntry::Source { pattern, .. }
        | LearnedFactEntry::LanguageSource { pattern, .. } => format!("source:{pattern}"),
        LearnedFactEntry::Sink { call, .. }
        | LearnedFactEntry::LanguageSink { call, .. }
        | LearnedFactEntry::LanguageSinkSlots { call, .. } => format!("sink:{call}"),
        LearnedFactEntry::Sanitizer { call, kind, .. }
        | LearnedFactEntry::LanguageSanitizer { call, kind, .. } => {
            format!("sanitizer:{call}({kind})")
        }
        LearnedFactEntry::Check {
            rule,
            call,
            unless_guard,
            ..
        } => {
            format!("check:{rule}({call}, guard={unless_guard:?})")
        }
        LearnedFactEntry::Policy {
            rule, when_call, ..
        } => format!("policy:{rule}({when_call})"),
        LearnedFactEntry::PolicyScoped {
            rule,
            when_call,
            package,
            ..
        } => format!("policy:{rule}({when_call}, pkg={package})"),
        LearnedFactEntry::MemoryContract {
            name,
            returns_fresh,
            consumes_params,
            ..
        } => {
            format!("mem:{name}(fresh={returns_fresh},consumes={consumes_params:?})")
        }
        LearnedFactEntry::WeakCrypto(fact) => {
            format!(
                "weak_crypto:{}(call={},slot={:?})",
                fact.rule_id, fact.call, fact.selector_slot
            )
        }
        LearnedFactEntry::IntegerOverflowRule {
            rule,
            wrap_threshold,
            ..
        } => format!("io_rule:{rule}(max={wrap_threshold})"),
        _ => format_structural_entry(entry),
    }
}

fn format_structural_entry(entry: &LearnedFactEntry) -> String {
    match entry {
        LearnedFactEntry::GuardBypass(f) => format!("guard_bypass(sinks={:?})", f.credential_sinks),
        LearnedFactEntry::SchemaPolicy(f) => format!("schema_policy(builders={:?})", f.builders),
        LearnedFactEntry::GrammarRole {
            language,
            node_kind,
            role,
        } => {
            format!("grammar_role:{language}:{node_kind}({role:?})")
        }
        LearnedFactEntry::GrammarFeature {
            language,
            node_kind,
            feature,
        } => {
            format!("grammar_feature:{language}:{node_kind}({feature:?})")
        }
        LearnedFactEntry::Allocator { name } => format!("allocator:{name}"),
        LearnedFactEntry::Deallocator { name } => format!("deallocator:{name}"),
        LearnedFactEntry::IdorFinderSink { call, keys } => {
            format!("idor_sink:{call}(keys={keys:?})")
        }
        LearnedFactEntry::IdorKey { key } => format!("idor_key:{key}"),
        LearnedFactEntry::Propagator {
            call,
            input_args,
            preserves_taint,
        } => {
            format!("propagator:{call}(args={input_args:?},taints={preserves_taint})")
        }
        LearnedFactEntry::GuardDenylistPattern { pattern } => format!("guard_denylist:{pattern}"),
        _ => "unknown_fact".to_string(),
    }
}

fn print_published_facts(facts: &[LearnedFact]) {
    for f in facts {
        let call = format_entry_tag(&f.entry);
        crate::output::errln!(
            "  [{}] {} <- {}  (applies to {})",
            f.status,
            call,
            f.families.join(", "),
            fact_languages(&f.entry)
        );
    }
}

/// Which languages a published fact arms on, for the build report.
///
/// A language-keyed fact ships once per member of its fact-language group, so
/// the report names every key the bundle carries rather than the fixture's own
/// extension - the surprise this fixes is a `.js` family whose fact looked
/// JavaScript-only and armed on `.ts` too.
fn fact_languages(entry: &LearnedFactEntry) -> String {
    // A learned weak-crypto rule carries its language on the fact itself
    // (not as a `Language*` variant), so report that key directly.
    if let LearnedFactEntry::WeakCrypto(fact) = entry {
        if let Some(language) = &fact.language {
            return language.clone();
        }
    }
    let langs: Vec<String> =
        frensense_engine::analysis::taint::facts::distribute_fact_language(entry)
            .iter()
            .filter_map(|e| {
                frensense_engine::analysis::taint::facts::entry_language(e).map(str::to_string)
            })
            .collect();
    if langs.is_empty() {
        "every language (unscoped fact)".to_string()
    } else {
        langs.join(", ")
    }
}

/// Compile a corpus directory into an .frc facts bundle.
pub fn run_facts_pipeline(corpus_dir: &Path, output_path: &Path) -> Result<(), String> {
    run_facts_pipeline_with_trust(corpus_dir, output_path, BundleTrust::Certified)
}

/// [`run_facts_pipeline`] with an explicit trust tier recorded in the header.
pub fn run_facts_pipeline_with_trust(
    corpus_dir: &Path,
    output_path: &Path,
    trust: BundleTrust,
) -> Result<(), String> {
    let (bytes, facts) = build_facts_bundle_with_trust(corpus_dir, trust)?;

    let loaded = load_bundle(&bytes)?;
    crate::output::errln!(
        "[facts] round-trip OK: {} learned facts in bundle ({} effective at this trust tier, {} sanitizer scopes)",
        loaded.learned_facts.len(),
        loaded.effective_learned_facts().len(),
        loaded.effective_sanitizer_scopes().len()
    );

    print_published_facts(&facts);

    std::fs::write(output_path, &bytes)
        .map_err(|e| format!("write {}: {e}", output_path.display()))?;
    crate::output::errln!(
        "Facts bundle written to {} ({} bytes)",
        output_path.display(),
        bytes.len()
    );
    Ok(())
}
