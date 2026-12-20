// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

/// The pack keys provider knowledge per dialect (JavaScript's own section,
/// TypeScript plus its SFC dialects in another), but a *learned* fact is a
/// statement about a call shape in shared syntax. A bundle taught from a `.js`
/// family armed on `.js`/`.jsx`/`.mjs` and not on `.ts`/`.tsx`; the same corpus
/// copied to `.ts` did the reverse. Publishing the fact once per group member
/// is what makes the language key an implementation detail instead of a gate.
///
/// Unscoped entries, and languages with no group, come back unchanged (one
/// element).
#[must_use]
pub fn distribute_fact_language(entry: &LearnedFactEntry) -> Vec<LearnedFactEntry> {
    // A weak-crypto rule carries its language on the fact itself rather than
    // as a `Language*` variant, so it is expanded here: a TypeScript family
    // arms the whole JS/TS fact-language group, matching the sink/source
    // behavior. `None` stays unscoped.
    if let LearnedFactEntry::WeakCrypto(fact) = entry {
        if let Some(language) = &fact.language {
            let group = frensense_lang::fact_language_group(language);
            if !group.is_empty() {
                return group
                    .iter()
                    .map(|language| {
                        let mut scoped = fact.clone();
                        scoped.language = Some((*language).to_string());
                        LearnedFactEntry::WeakCrypto(scoped)
                    })
                    .collect();
            }
        }
        return vec![entry.clone()];
    }
    let Some(language) = entry_language(entry) else {
        return vec![entry.clone()];
    };
    let group = frensense_lang::fact_language_group(language);
    if group.is_empty() {
        return vec![entry.clone()];
    }
    group.iter().map(|l| retarget_language(entry, l)).collect()
}

/// Clone a language-keyed entry under another language key. Unscoped entries
/// (which have no key to move) are cloned as they are.
fn retarget_language(entry: &LearnedFactEntry, language: &str) -> LearnedFactEntry {
    let language = language.to_string();
    match entry {
        LearnedFactEntry::LanguageSink { call, role, .. } => LearnedFactEntry::LanguageSink {
            language,
            call: call.clone(),
            role: role.clone(),
        },
        LearnedFactEntry::LanguageSinkGlobalOnly { call, .. } => {
            LearnedFactEntry::LanguageSinkGlobalOnly {
                language,
                call: call.clone(),
            }
        }
        LearnedFactEntry::LanguageSinkSlots {
            call,
            package,
            dangerous_args,
            binding_args_safe,
            ..
        } => LearnedFactEntry::LanguageSinkSlots {
            language,
            call: call.clone(),
            package: package.clone(),
            dangerous_args: dangerous_args.clone(),
            binding_args_safe: *binding_args_safe,
        },
        LearnedFactEntry::LanguageSinkScopedRole {
            call,
            package,
            role,
            ..
        } => LearnedFactEntry::LanguageSinkScopedRole {
            language,
            call: call.clone(),
            package: package.clone(),
            role: role.clone(),
        },
        LearnedFactEntry::LanguageIdorSink { call, keys, .. } => {
            LearnedFactEntry::LanguageIdorSink {
                language,
                call: call.clone(),
                keys: keys.clone(),
            }
        }
        LearnedFactEntry::LanguageSource {
            pattern, package, ..
        } => LearnedFactEntry::LanguageSource {
            language,
            pattern: pattern.clone(),
            package: package.clone(),
        },
        LearnedFactEntry::LanguageSanitizer {
            call,
            package,
            kind,
            guard_style,
            ..
        } => LearnedFactEntry::LanguageSanitizer {
            language,
            call: call.clone(),
            package: package.clone(),
            kind: kind.clone(),
            guard_style: *guard_style,
        },
        LearnedFactEntry::LanguagePropagator {
            call,
            tainted_arg,
            tainted_receiver,
            ..
        } => LearnedFactEntry::LanguagePropagator {
            language,
            call: call.clone(),
            tainted_arg: *tainted_arg,
            tainted_receiver: *tainted_receiver,
        },
        LearnedFactEntry::LanguageSessionRoot { root, .. } => {
            LearnedFactEntry::LanguageSessionRoot {
                language,
                root: root.clone(),
            }
        }
        LearnedFactEntry::LanguageRoutePattern { pattern, .. } => {
            LearnedFactEntry::LanguageRoutePattern {
                language,
                pattern: pattern.clone(),
            }
        }
        LearnedFactEntry::LanguageHttpClient { call, .. } => LearnedFactEntry::LanguageHttpClient {
            language,
            call: call.clone(),
        },
        LearnedFactEntry::LanguageAmbiguousVerbs { values, .. } => {
            LearnedFactEntry::LanguageAmbiguousVerbs {
                language,
                values: values.clone(),
            }
        }
        other => other.clone(),
    }
}
