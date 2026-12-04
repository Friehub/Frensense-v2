// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::Advisory;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;
pub(super) fn load_advisories(path: &Path) -> Result<BTreeMap<String, Advisory>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read advisory index {}: {e}", path.display()))?;
    let raw: BTreeMap<String, Advisory> =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    Ok(raw
        .into_iter()
        .map(|(k, v)| (k.to_ascii_uppercase(), v))
        .collect())
}

pub(super) fn advisory_ids(src: &str) -> Vec<String> {
    let re = Regex::new(
        r"(?i)(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|OSV-\d{4}-\d+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4})",
    )
    .expect("static regex");
    re.find_iter(src)
        .map(|m| m.as_str().to_ascii_uppercase())
        .collect()
}
