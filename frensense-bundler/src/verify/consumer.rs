// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Consumer tables and expectations: what a loaded bundle arms, and which
//! outcomes the corpus declares.

use super::*;

/// Every `*_heldout_positive*` / `*_heldout_negative*` file under the corpus.
pub(super) fn heldout_files(corpus: &Path) -> Vec<PathBuf> {
    let mut stack = vec![corpus.to_path_buf()];
    let mut out = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.contains("_heldout_positive") || name.contains("_heldout_negative") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Read `expected.json` (`{"cases": {"family:positive": "alerts", ...}}`).
///
/// A missing file is no expectations, not an error. A malformed one is: a
/// silently ignored expectation is a claim nobody verifies.
pub(super) fn load_expected(path: &Path) -> Result<BTreeMap<String, Expectation>, String> {
    if !path.is_file() {
        return Ok(BTreeMap::new());
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = BTreeMap::new();
    let cases = parsed
        .get("cases")
        .and_then(|c| c.as_object())
        .ok_or_else(|| {
            format!(
                "{}: expected `{{\"cases\": {{ \"<case>\": \"alerts\"|\"quiet\" }}}}`",
                path.display()
            )
        })?;
    for (name, value) in cases {
        let Some(raw) = value.as_str() else {
            return Err(format!("{}: `{name}` must be a string", path.display()));
        };
        let Some(expectation) = Expectation::parse(raw) else {
            return Err(format!(
                "{}: `{name}` has unknown outcome `{raw}` (alerts, quiet)",
                path.display()
            ));
        };
        out.insert(name.clone(), expectation);
    }
    Ok(out)
}

/// The tables a consumer builds when it loads this bundle for a family's files.
pub(super) fn consumer_tables(loaded: &LoadedBundle, f: &Family) -> (TaintConfig, FactTable) {
    let exts: Vec<&str> = f
        .positives
        .iter()
        .chain(f.negatives.iter())
        .map(|(_, _, ext)| ext.as_str())
        .collect();
    consumer_tables_for(loaded, &exts)
}

/// [`consumer_tables`] for an explicit extension set (held-out files are not
/// part of a family).
///
/// Mirrors the consumer's join exactly (`src/engine/project/runner.rs`): the
/// embedded default pack's language-agnostic and language-keyed entries at
/// [`Provenance::Spec`], its store-sink base kinds, then the bundle's facts and
/// side tables last-wins, then the learned source patterns widened into the
/// config. Without the pack, built-in taint rules never arm here and every
/// family whose positive the engine already flags replays as a false failure.
pub(super) fn consumer_tables_for(
    loaded: &LoadedBundle,
    exts: &[&str],
) -> (TaintConfig, FactTable) {
    let pack = crate::format::default_pack();
    let (mut config, mut facts) =
        tables_from_exts_with_pack(exts.iter().copied(), pack.learned_facts.as_slice());
    facts.apply_sink_base_kinds(
        pack.sink_base_kinds
            .iter()
            .map(|s| (s.call.as_str(), s.package.as_deref(), s.kinds.as_slice())),
    );
    let entries = loaded.effective_learned_facts();
    facts.merge(&fact_table_from_entries_with(&entries, Provenance::Learned));
    apply_language_entries(
        &mut config,
        &mut facts,
        &entries,
        &languages_for_exts(exts.iter().copied()),
    );
    for s in loaded.effective_sanitizer_scopes() {
        facts.qualify_sanitizer(s.call, s.package, s.classes, s.args);
    }
    facts.apply_sink_roles(loaded.sink_roles.iter().filter_map(|s| {
        SinkRole::from_tag(&s.role).map(|role| {
            (
                s.call.as_str(),
                s.package.as_deref(),
                role,
                s.label.as_deref(),
            )
        })
    }));
    facts.apply_sink_base_kinds(
        loaded
            .sink_base_kinds
            .iter()
            .map(|s| (s.call.as_str(), s.package.as_deref(), s.kinds.as_slice())),
    );
    for pattern in facts.source_patterns() {
        config.sources.insert(pattern.to_string());
    }
    (config, facts)
}
