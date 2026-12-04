// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub. All rights reserved.
// Commercial use requires a separate license: https://friehub.com/licensing

fn concat2(a: &str, b: &str) -> String {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    s.push_str(b);
    s
}

/// Resolves a module specifier (e.g. `"./sink_raw"`, `".utils"`) relative to `from_file`
/// against the known file paths in the program.
pub(crate) fn resolve_module_path(
    from_file: &str,
    specifier: &str,
    known_files: &[String],
) -> Option<String> {
    let from_norm = from_file.replace('\\', "/");
    let parent = std::path::Path::new(&from_norm)
        .parent()
        .unwrap_or(std::path::Path::new(""));

    let spec_clean = specifier.trim_matches(['"', '\'']);
    let mut parts: Vec<&str> = parent
        .iter()
        .filter_map(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();

    if spec_clean.starts_with('.') {
        if spec_clean.starts_with("./") || spec_clean.starts_with("../") {
            for segment in spec_clean.split('/') {
                if segment.is_empty() || segment == "." {
                    continue;
                } else if segment == ".." {
                    parts.pop();
                } else {
                    parts.push(segment);
                }
            }
        } else {
            let dot_count = spec_clean.chars().take_while(|c| *c == '.').count();
            let rest = &spec_clean[dot_count..];
            for _ in 1..dot_count {
                parts.pop();
            }
            if !rest.is_empty() {
                for segment in rest.split('.') {
                    if !segment.is_empty() {
                        parts.push(segment);
                    }
                }
            }
        }
    } else {
        let clean = spec_clean
            .trim_start_matches("crate::")
            .trim_start_matches("super::");
        for segment in clean.split('/') {
            for subsegment in segment.split("::") {
                if !subsegment.is_empty() {
                    parts.push(subsegment);
                }
            }
        }
    }

    let candidate_base = parts.join("/");
    let candidate_stem = candidate_base.rsplit('/').next().unwrap_or(&candidate_base);

    for known_file in known_files {
        let normalized = known_file.replace('\\', "/");
        if normalized == candidate_base {
            return Some(known_file.clone());
        }
        for ext in &[
            ".ts", ".js", ".tsx", ".jsx", ".mts", ".cts", ".vue", ".py", ".rs", ".go", ".c",
            ".mjs", ".cjs",
        ] {
            if normalized == concat2(&candidate_base, ext) {
                return Some(known_file.clone());
            }
        }
        for index in &[
            "/index.ts",
            "/index.js",
            "/index.tsx",
            "/index.jsx",
            "/mod.rs",
            "/__init__.py",
        ] {
            if normalized == concat2(&candidate_base, index) {
                return Some(known_file.clone());
            }
        }
    }

    let mut stem_matches = Vec::new();
    for known_file in known_files {
        let normalized = known_file.replace('\\', "/");
        let stem = std::path::Path::new(&normalized)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if stem == candidate_stem {
            stem_matches.push(known_file.clone());
        }
    }
    if stem_matches.len() == 1 {
        return Some(stem_matches.remove(0));
    }
    None
}
