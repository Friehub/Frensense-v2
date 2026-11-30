// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Generated variants: a taught fact must survive a renamed binding and must
//! not fire on the same call reached through another package.

use super::*;

pub(super) fn push_case(
    report: &mut Report,
    recorded: &BTreeMap<String, Expectation>,
    names: &mut Vec<String>,
    name: String,
    claims: Expectation,
    alerts: bool,
) {
    let observed = if alerts {
        Expectation::Alerts
    } else {
        Expectation::Quiet
    };
    names.push(name.clone());
    report.cases.push(Case {
        recorded: recorded.get(&name).copied(),
        name,
        claims,
        observed,
    });
}

/// A generated variant that must keep (or lose) the alert under a rewrite.
pub(super) struct GeneratedVariant {
    pub(super) name: &'static str,
    pub(super) files: Vec<(String, String, String)>,
    pub(super) claims: Expectation,
}

/// Rewrites of a positive that the learned fact must survive, and one it must
/// not follow.
///
/// Only rewrites that actually changed the source are emitted: a fixture with
/// no resolvable import binding gets no renamed variant rather than a case
/// that silently asserts nothing.
pub(super) fn variants(f: &Family) -> Vec<GeneratedVariant> {
    let mut out = Vec::new();
    let Some((name, src, ext)) = f.positives.first() else {
        return out;
    };
    let Some(spec) = frensense_lang::spec_for_ext(ext) else {
        return out;
    };
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&spec.tree_sitter_language()).is_err() {
        return out;
    }
    let Some(tree) = parser.parse(src, None) else {
        return out;
    };
    let imports = spec.extract_imports(tree.root_node(), src);
    let Some(binding) = imports
        .iter()
        .map(|i| i.local_name.as_str())
        .find(|n| n.len() > 1)
    else {
        return out;
    };

    // Renamed binding: the fact follows the call, not the spelling.
    let renamed = rename_word(src, binding, &format!("{binding}_r"));
    if renamed != *src {
        out.push(GeneratedVariant {
            name: "renamed-vars",
            files: vec![(name.clone(), renamed, ext.clone())],
            claims: Expectation::Alerts,
        });
    }

    // Same call, another package: a package-scoped fact must not follow.
    if let Some(package) = imports
        .iter()
        .map(|i| i.package.as_str())
        .find(|p| !p.is_empty() && *p != binding)
    {
        let decoy = "decoy_pkg_xyz";
        let rewritten = src.replace(package, decoy);
        if rewritten != *src {
            out.push(GeneratedVariant {
                name: "other-package",
                files: vec![(name.clone(), rewritten, ext.clone())],
                claims: Expectation::Quiet,
            });
        }
    }
    out
}

/// Replace whole-word occurrences of `old` with `new`.
///
/// Word boundaries are the identifier rule the fixture needs (an import binding
/// is a whole identifier); substring replacement would corrupt nearby names and
/// turn a variant into a parse failure.
pub(super) fn rename_word(src: &str, old: &str, new: &str) -> String {
    if old.is_empty() {
        return src.to_string();
    }
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(idx) = rest.find(old) {
        out.push_str(&rest[..idx]);
        let before_ok = match out.chars().next_back() {
            Some(c) => !is_ident_char(c),
            None => true,
        };
        let after = rest[idx + old.len()..].chars().next();
        let after_ok = match after {
            Some(c) => !is_ident_char(c),
            None => true,
        };
        if before_ok && after_ok {
            out.push_str(new);
        } else {
            out.push_str(&rest[idx..idx + old.len()]);
        }
        rest = &rest[idx + old.len()..];
    }
    out.push_str(rest);
    out
}

pub(super) fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}
