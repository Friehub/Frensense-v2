// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Bundle construction: corpus pairs → replay-verified facts → `.frc` bytes.

use crate::fact_extract::{extract_facts, group_families};
use crate::format::{
    write_bundle_pinned_with_trust, BundlePattern, BundlePayload, BundleTrust, EngineRequirement,
};
use crate::sanitizer_qualification::{
    sanitizer_arg_evidence, sanitizer_tables, verify_sanitizer_class_scope,
};
use frensense_engine::analysis::taint::facts::LearnedFactEntry;

/// §9 pipeline: corpus pairs → replay-verified learned facts → bundle bytes.
///
/// Returns the bundle plus a summary of the published facts for reporting.
pub fn build_facts_bundle(
    corpus_dir: &std::path::Path,
) -> Result<(Vec<u8>, Vec<crate::fact_extract::LearnedFact>), String> {
    build_facts_bundle_with_trust(corpus_dir, BundleTrust::Certified)
}

/// [`build_facts_bundle`] with an explicit trust tier. `Community` bundles
/// are filtered by [`crate::format::LoadedBundle::effective_learned_facts`]
/// on load exactly like any third-party bundle.
pub fn build_facts_bundle_with_trust(
    corpus_dir: &std::path::Path,
    trust: BundleTrust,
) -> Result<(Vec<u8>, Vec<crate::fact_extract::LearnedFact>), String> {
    let families = group_families(corpus_dir)?;
    crate::output::errln!(
        "[facts] {} families grouped from {}",
        families.len(),
        corpus_dir.display()
    );
    // A corpus that groups nothing is a broken corpus, not a bundle with no
    // facts. Writing the empty `.frc` anyway made a mistyped directory name or
    // an unsupported extension look exactly like a successful build.
    if families.is_empty() {
        return Err(format!(
            "corpus {} groups no families: no <family>_positive/_negative pair is named \
             after a supported language",
            corpus_dir.display()
        ));
    }

    // A declared class is a contract with the registry: the sink role, the
    // report card and the CLI's classification all come from it, so a typo
    // would ship facts nothing downstream can name. Lint reports it too, but a
    // build must not depend on lint having run, so the contract is enforced
    // here for every caller.
    if let Some(known) = crate::lint::declared_class_ids(corpus_dir, None)? {
        let mut unknown: Vec<String> = families
            .iter()
            .filter_map(|f| f.metadata.class.clone())
            .filter(|c| !known.contains(c))
            .collect();
        unknown.sort();
        unknown.dedup();
        if !unknown.is_empty() {
            return Err(format!(
                "unknown bug class {}: not declared in bug_classes.json",
                unknown
                    .iter()
                    .map(|c| format!("`{c}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    // Declarative facts (`facts.txt`): each line names the family that has to
    // justify it. They enter the gate as that family's candidate, so a
    // declaration is verified exactly like a mined fact and a line nothing
    // supports publishes nothing.
    let declared = crate::extract::facts_file::load(corpus_dir)?;
    if !declared.is_empty() {
        crate::output::errln!("[facts] {} declared fact(s) from facts.txt", declared.len());
    }

    // The table is the gate's working set; the payload ships the entries.
    let (_, published) = if declared.is_empty() {
        extract_facts(&families)
    } else {
        let pairs: Vec<(String, crate::extract::Candidate)> = declared
            .into_iter()
            .map(|d| (d.family, d.candidate))
            .collect();
        crate::extract::extract_facts_with_declared(
            &families,
            &crate::extract::family_tables,
            &pairs,
        )
    };
    // Resolve every sanitizer's argument slots first: the canary below must
    // replay the exact qualification the payload ships.
    let evidence = sanitizer_arg_evidence(&families, &published);
    verify_sanitizer_class_scope(&families, &published, &evidence)?;

    // Payload: one metadata pattern per family + the published facts.
    let tables = payload_tables(&published, &families);
    let (sanitizer_scopes, sanitizer_args) = sanitizer_tables(&published, &evidence);
    let patterns = family_patterns(&families, &published);
    warn_unshippable_by_trust(trust, &published);

    let count = tables.entries.len().max(patterns.len()) as u32;
    // Current payload version (`format::BUNDLE_VERSION`); its shape is the
    // `BundlePayload` alias, so the writer and the reader cannot drift.
    let payload = BundlePayload {
        patterns,
        learned_facts: tables.entries,
        policy_pack: Vec::new(),
        sanitizer_scopes,
        policy_meta: tables.policy_meta,
        sanitizer_args,
        sink_base_kinds: Vec::new(),
        sink_roles: tables.sink_roles,
    };

    // A corpus bundle is meant to be handed to other people's scanners, so it
    // declares the engine series its families were replay-gated against.
    // Bundles without the range still load (the strict vocabulary fingerprint
    // is always checked), but a distribution that can say "this targets 0.9"
    // should.
    let engine = EngineRequirement::parse_triple(frensense_engine::VERSION).unwrap_or([0, 0, 0]);
    let bytes = write_bundle_pinned_with_trust(
        &payload,
        count,
        EngineRequirement::same_series(engine),
        trust,
    )?;
    Ok((bytes, published))
}

/// The fact tables a payload ships beside its patterns.
struct PayloadTables {
    entries: Vec<LearnedFactEntry>,
    policy_meta: Vec<crate::format::PolicyMeta>,
    sink_roles: Vec<crate::format::SinkRoleScope>,
}

/// Build the payload's fact entries.
///
/// A learned sink is built neutral (`role: Other`, no label) and pack
/// sanitizers are role-gated, so a sink shipped without a role is cut by
/// nothing: the family whose negative proves `secure_filename` could never
/// publish. The role comes from what the family declared - its `class:` or,
/// failing that, its `cwe:` - the same pair the reporting path classifies by.
fn payload_tables(
    published: &[crate::fact_extract::LearnedFact],
    families: &[crate::extract::Family],
) -> PayloadTables {
    let mut entries: Vec<frensense_engine::analysis::taint::facts::LearnedFactEntry> =
        Vec::with_capacity(published.len());
    let mut policy_meta: Vec<crate::format::PolicyMeta> = Vec::new();
    // A learned sink is built neutral (`role: Other`, no label) and pack
    // sanitizers are role-gated, so a sink shipped without a role is cut by
    // nothing: the family whose negative proves `secure_filename` could never
    // publish. The role comes from what the family declared - its `class:` or,
    // failing that, its `cwe:`, the same pair the reporting path classifies by.
    let mut sink_roles: Vec<crate::format::SinkRoleScope> = Vec::new();
    for f in published {
        let (call, package) = match &f.entry {
            LearnedFactEntry::Sink { call, package, .. }
            | LearnedFactEntry::LanguageSinkSlots { call, package, .. } => (call, package),
            _ => continue,
        };
        let derived = f
            .families
            .iter()
            .filter_map(|id| families.iter().find(|fam| &fam.id == id))
            .find_map(|fam| crate::extract::sink_role_for_metadata(&fam.metadata));
        let Some((role, label)) = derived else {
            continue;
        };
        sink_roles.push(
            crate::format::SinkRoleScope::new(call.clone(), package.clone(), role)
                .with_label(label),
        );
    }
    for f in published {
        // One entry per language in the fact's group: a `.js`-taught fact also
        // arms on `.ts`/`.tsx`, and a `.ts`-taught fact on `.js`/`.jsx`, so the
        // fixture's extension stops deciding which files the bundle covers.
        entries
            .extend(frensense_engine::analysis::taint::facts::distribute_fact_language(&f.entry));
        // A policy's tier/lifecycle are authored family metadata. They ride in
        // the payload's `policy_meta` table rather than in a wire variant, so
        // the engine's `PolicyFact` keeps its published shape.
        if let LearnedFactEntry::Policy { rule, .. } | LearnedFactEntry::PolicyScoped { rule, .. } =
            &f.entry
        {
            let meta = f
                .families
                .iter()
                .filter_map(|id| families.iter().find(|fam| &fam.id == id))
                .map(|fam| &fam.metadata)
                .find(|m| m.tier.is_some() || m.status.is_some());
            if let Some(meta) = meta {
                policy_meta.push(crate::format::PolicyMeta {
                    rule: rule.clone(),
                    tier: meta.tier.clone().unwrap_or_default(),
                    status: meta.status.clone().unwrap_or_default(),
                });
            }
        }
    }
    PayloadTables {
        entries,
        policy_meta,
        sink_roles,
    }
}

/// Warn at build time when facts the gate just verified will not ship: a
/// non-certified bundle is filtered on load by the trust tier's rules.
fn warn_unshippable_by_trust(trust: BundleTrust, published: &[crate::fact_extract::LearnedFact]) {
    if !matches!(trust, BundleTrust::Certified) {
        let mut sanitizers = 0usize;
        let mut shippable = 0usize;
        for f in published {
            let package = match &f.entry {
                LearnedFactEntry::Sanitizer { package, .. }
                | LearnedFactEntry::LanguageSanitizer { package, .. } => package,
                _ => continue,
            };
            sanitizers += 1;
            if trust.may_ship_sanitizer(&f.classes, package.as_deref()) {
                shippable += 1;
            }
        }
        if shippable < sanitizers {
            crate::output::errln!(
                "[facts] trust {trust:?}: {shippable}/{sanitizers} sanitizer facts ship; the rest lack a \
                 package/receiver scope the tier requires",
            );
        }
    }
}

/// One advisory pattern per family that published something, sorted by id for a
/// deterministic payload.
///
/// A pattern is an advisory join: its metadata is attached to the findings its
/// `rules` cause, and a family the gate taught nothing from causes none.
fn family_patterns(
    families: &[crate::extract::Family],
    published: &[crate::fact_extract::LearnedFact],
) -> Vec<BundlePattern> {
    // One advisory pattern per family, sorted by id for a deterministic
    // payload. Metadata comes from the family's `[frensense]` comment block
    // (parsed during grouping); families without a block ship all-None.
    // `rules` joins the pattern to the findings the family's published
    // facts cause (checker rule ids + learned sink names), so the consumer
    // can attach this metadata when one of those findings fires.
    let mut family_ids: Vec<String> = families.iter().map(|f| f.id.clone()).collect();
    family_ids.sort();
    // Only families that published something ship a pattern. A pattern is an
    // advisory join: its metadata is attached to the findings its `rules`
    // cause, and a family the gate taught nothing from causes none. Shipping it
    // anyway added report cards for defects the bundle can never report.
    let teaching: std::collections::BTreeSet<&str> = published
        .iter()
        .flat_map(|f| f.families.iter().map(String::as_str))
        .collect();
    family_ids.retain(|id| teaching.contains(id.as_str()));
    let mut patterns: Vec<BundlePattern> = Vec::with_capacity(family_ids.len());
    let empty = crate::fact_extract::FamilyMetadata::default();
    for id in &family_ids {
        let family = families.iter().find(|f| f.id == *id);
        let meta = family.map(|f| &f.metadata).unwrap_or(&empty);
        let mut rules: Vec<String> = published
            .iter()
            .filter(|f| f.families.iter().any(|fam| fam == id))
            .flat_map(|f| f.entry.finding_identities())
            .collect();
        rules.sort();
        rules.dedup();
        patterns.push(BundlePattern {
            id: id.clone(),
            observation: meta.observation.clone(),
            impact: meta.impact.clone(),
            improvement: meta.improvement.clone(),
            cwe: meta.cwe.clone(),
            cvss: meta.cvss,
            owasp: meta.owasp.clone(),
            severity: meta.severity.clone(),
            rules,
        });
    }
    patterns
}
