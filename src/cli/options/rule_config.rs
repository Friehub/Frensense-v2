// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use std::path::Path;

/// Read the `[rules]` section of a project config file.
///
/// Deliberately a small, dependency-free reader: the file is a list of rule
/// ids, and a full TOML parser adds a dependency for one section. Accepts
/// both `disable = ["a", "b"]` and a bare comma-separated value.
pub fn read_rule_config(path: &Path) -> std::result::Result<(Vec<String>, Vec<String>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut in_rules = false;
    let mut disable = Vec::new();
    let mut only = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_rules = line.trim_matches(['[', ']', ' '].as_slice()) == "rules";
            continue;
        }
        if !in_rules {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let target = match key.trim() {
            "disable" => &mut disable,
            "only" => &mut only,
            _ => continue,
        };
        let value = value.trim().trim_matches(['[', ']'].as_slice());
        for id in value
            .split(',')
            .map(str::trim)
            .map(|s| s.trim_matches(['"', '\''].as_slice()))
        {
            if !id.is_empty() && !target.iter().any(|x: &String| x == id) {
                target.push(id.to_string());
            }
        }
    }
    Ok((disable, only))
}
