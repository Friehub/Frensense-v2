// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Installing learned facts language by language.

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
        LearnedFactEntry::LanguageAmbiguousVerbs { values, .. } => {
            LearnedFactEntry::LanguageAmbiguousVerbs {
                language,
                values: values.clone(),
            }
        }
        other => other.clone(),
    }
}

/// Install language-keyed default-pack knowledge (Phase 6.2) into the scan's
/// `TaintConfig` and `FactTable` together, filtered to the scan's languages
/// (`spec.name()` keys; `"*"` matches every language).
///
/// Since Phase 6.2d this is the SOLE source of the provider knowledge
/// (sinks, sources, sanitizers, propagators, IDOR vocabulary, session
/// roots, route patterns): the spec seed carries none of it. The
/// wildcard group installs first, then one group per scan language in
/// caller order (first appearance of each scanned extension), each built in
/// a fresh temp table with the same or-insert/bare-wins rules the former
/// per-spec seed used and merged in - cross-language key
/// collisions resolved by the same last-merge-wins rule.
pub fn apply_language_entries(
    config: &mut TaintConfig,
    facts: &mut FactTable,
    entries: &[LearnedFactEntry],
    languages: &[&str],
) {
    // Group the language-keyed entries by their language key, preserving
    // pack order within each group (sink names before per-slot rules
    // before idor keys, as the generator emits them).
    let mut groups: FxHashMap<&str, Vec<&LearnedFactEntry>> = FxHashMap::default();
    for e in entries {
        if let Some(lang) = entry_language(e) {
            groups.entry(lang).or_default().push(e);
        }
    }
    if groups.is_empty() {
        return;
    }
    // Install order: the wildcard group first (shared sections), then the
    // scan's languages in caller order, deduped.
    let mut order: Vec<&str> = Vec::with_capacity(languages.len() + 1);
    order.push("*");
    for l in languages {
        if *l != "*" && !order.contains(l) {
            order.push(l);
        }
    }
    for lang in order {
        let Some(group) = groups.get(lang) else {
            continue;
        };
        // Build this language's contribution in a fresh temp table, exactly
        // like a per-spec seed merge, then install it. The wildcard group is
        // genuinely language-agnostic and merges into the shared name space;
        // every other group is filed under its own language key, because a
        // bare call name is not portable across languages (Rust
        // `File::create` vs a JS `prisma.model.create`).
        let mut c = TaintConfig::default();
        let mut f = FactTable::default();
        install_language_group(&mut c, &mut f, group);
        config.sanitizers.extend(c.sanitizers);
        if lang == "*" {
            config.sources.extend(c.sources);
            config.sinks.extend(c.sinks);
            facts.merge(&f);
        } else {
            // Sources are language-keyed too: `input` is caller data in
            // TypeScript and an unrelated local in Rust, so a shared set
            // would seed taint from names that mean nothing in the file
            // being scanned.
            facts
                .lang_sources
                .entry(lang.to_string())
                .or_default()
                .extend(c.sources);
            facts.merge_language(lang, &f);
            // Everything except the sink signatures stays language-agnostic
            // bookkeeping (receiver roots, ambiguous verbs, session roots,
            // IDOR keys, propagators): those are name-keyed hints, not sink
            // arming, and the sink lookup above already scopes by language.
            let mut rest = f;
            rest.sink_signatures.clear();
            facts.merge(&rest);
        }
    }
}

/// One language group, in pack order: the language's ambiguous-verb
/// vocabulary, sink names, sink slots, idor sinks, sources, sanitizers,
/// propagators, session roots, route patterns.
fn install_language_group(
    config: &mut TaintConfig,
    facts: &mut FactTable,
    group: &[&LearnedFactEntry],
) {
    // The pack's per-language ambiguous-verb vocabulary (Phase 6.6:
    // formerly the language spec's `known_ambiguous_verbs`), consulted
    // while installing the dotted sink entries below. Pre-scanned from
    // this group so the receiver gating never depends on entry order
    // within the section.
    let ambiguous: Vec<&str> = group
        .iter()
        .filter_map(|e| match e {
            LearnedFactEntry::LanguageAmbiguousVerbs { values, .. } => Some(values),
            _ => None,
        })
        .flatten()
        .map(String::as_str)
        .collect();
    // Names this language declares as plain (undotted) sinks. A dotted
    // entry whose last segment is NOT among them is receiver-qualified by
    // construction (`yaml.load`, `res.send`): collapsing it to the bare
    // last segment must not turn every `.load()` / `.send()` in the
    // program into a sink, so those last segments are verb-gated too.
    let bare_sink_names: Vec<&str> = group
        .iter()
        .filter_map(|e| match e {
            LearnedFactEntry::LanguageSink { call, .. } if !call.contains('.') => {
                Some(call.as_str())
            }
            _ => None,
        })
        .collect();
    // Roles the same group declares for its package-scoped rows, keyed by
    // (package, call). Pre-scanned because the slot fact installs the
    // signature and the role entry classifies it: a scoped row has no
    // universal twin to inherit a role from, so resolving through the
    // universal table alone left it `Other`.
    let scoped_roles: Vec<(
        &str,
        &str,
        crate::analysis::taint::role::SinkRole,
        Option<String>,
    )> = group
        .iter()
        .filter_map(|e| match e {
            LearnedFactEntry::LanguageSinkScopedRole {
                call,
                package,
                role,
                ..
            } => Some((
                package.as_str(),
                call.as_str(),
                crate::analysis::taint::role::sink_role_from_name(role),
                crate::analysis::taint::role::sink_label_slug_from_role_str(role).map(String::from),
            )),
            _ => None,
        })
        .collect();
    for e in group {
        match e {
            LearnedFactEntry::LanguageSinkGlobalOnly { call, .. } => {
                // Mark-only fact (WI-12): the language's `LanguageSink`
                // entry carries the sink semantics; this flips the
                // `global_only` flag on the already-published signature so
                // a receiver-qualified call matches only under a resolved
                // origin (`engine.eval(x)` vs the global `eval`).
                let last = call.rsplit('.').next().unwrap_or(call);
                if let Some(sig) = facts.sink_signatures.get_mut(call.as_str()) {
                    sig.global_only = true;
                }
                if last != call
                    && let Some(sig) = facts.sink_signatures.get_mut(last)
                {
                    sig.global_only = true;
                }
            }
            LearnedFactEntry::LanguageSink { call, role, .. } => {
                let slug = crate::analysis::taint::role::sink_label_slug_from_role_str(role)
                    .map(String::from);
                let role = crate::analysis::taint::role::sink_role_from_name(role);
                let key = call.as_str();
                let last = key.rsplit('.').next().unwrap_or(key);
                facts
                    .sink_signatures
                    .entry(key.to_string())
                    .or_insert_with(|| SinkSignature {
                        role,
                        label: slug.clone(),
                        ..SinkSignature::all_args(key)
                    });
                config.sinks.insert(last.to_string());
                if last != key {
                    facts
                        .sink_signatures
                        .entry(last.to_string())
                        .or_insert_with(|| SinkSignature {
                            role,
                            label: slug.clone(),
                            ..SinkSignature::all_args(key)
                        });
                    if let Some(root) = key.split('.').next() {
                        facts
                            .receiver_roles
                            .entry((root.to_string(), last.to_string()))
                            .or_insert(role);
                        if let Some(s) = &slug {
                            facts
                                .receiver_labels
                                .entry((root.to_string(), last.to_string()))
                                .or_insert_with(|| s.clone());
                        }
                        // The bare shadow this declaration publishes is a
                        // shadow of a QUALIFIED sink: it must arm only
                        // under the root the declaration named, or every
                        // receiver in the program inherits the library's
                        // semantics (`json.loads` from `pickle.loads`).
                        facts
                            .receiver_qualified_sinks
                            .entry(last.to_string())
                            .or_default()
                            .insert(root.to_string());
                        // A last segment this language never declares bare
                        // is receiver-qualified by construction
                        // (`yaml.load`, `res.send`): collapsing it to the
                        // bare segment must not turn every `.load()` /
                        // `.send()` in the program into a sink, so it is
                        // verb-gated as well as root-gated.
                        if ambiguous.contains(&last) || !bare_sink_names.contains(&last) {
                            facts.verb_sinks.insert(last.to_string());
                            facts.client_roots.insert(root.to_string());
                        }
                    }
                } else {
                    // A bare declaration is the receiver-agnostic form: the
                    // name is the language builtin's own (`eval`, `exec`,
                    // `open`). It keeps matching any receiver, so it is
                    // NOT receiver-gated.
                    facts.bare_sink_names.insert(last.to_string());
                    if ambiguous.contains(&last) {
                        // Bare ambiguous verb with no dotted client entry in
                        // this pack: still arm verb-gating so the name only
                        // counts as a sink on a *qualified* receiver (see
                        // is_sink_call_scoped). Without this, `execute`,
                        // `aggregate`, `delete` ... sink any receiver in the
                        // program (RecipeExecutor.execute, Prisma
                        // db.trade.aggregate, array helpers, ...) - measured
                        // 10+ false-positive advisories on one live TS repo.
                        // Client roots must still come from dotted entries,
                        // which is exactly the point: an unqualified bare
                        // verb matches nothing by name alone.
                        facts.verb_sinks.insert(last.to_string());
                    }
                }
            }
            LearnedFactEntry::LanguageSinkSlots {
                call,
                package,
                dangerous_args,
                binding_args_safe,
                ..
            } => {
                // The row's own role wins: a package-scoped row has no
                // universal twin to inherit from, so resolving exclusively
                // through `sink_signatures` installed it as `Other` and the
                // finding reported without its class (and no role-gated
                // sanitizer could reach it). The universal twin stays the
                // fallback for a scoped row that narrows a bare sink.
                let (role, label) = facts
                    .sink_signatures
                    .get(call.as_str())
                    .map(|s| (s.role, s.label.clone()))
                    .or_else(|| {
                        let pkg = package.as_deref()?;
                        scoped_roles
                            .iter()
                            .find(|(p, c, _, _)| *p == pkg && *c == call.as_str())
                            .map(|(_, _, role, label)| (*role, label.clone()))
                    })
                    .unwrap_or_default();
                let entry = SinkSignature {
                    call: call.clone(),
                    package: package.clone(),
                    dangerous_args: dangerous_args.clone(),
                    binding_args_safe: *binding_args_safe,
                    idor_keys: Vec::new(),
                    role,
                    label,
                    global_only: false,
                    base_kinds: Vec::new(),
                };
                match package {
                    Some(pkg) => {
                        // Package-scoped fact: install ONLY under
                        // (package, call). No universal signature, no
                        // bare-name aliases, no `config.sinks` entry,
                        // matching is origin-gated (`is_sink_call_scoped`
                        // -> `sink_signature_scoped`), so an unrelated
                        // receiver or an unimported file never inherits
                        // the framework's sink semantics. Also store the
                        // last-segment key so receiver-call matching (the
                        // walker matches on the method's last segment)
                        // resolves the scoped fact.
                        facts
                            .scoped_sink_signatures
                            .insert((pkg.clone(), call.clone()), entry.clone());
                        let last = call
                            .rsplit('.')
                            .next()
                            .map(String::from)
                            .unwrap_or_else(|| call.clone());
                        if last != *call {
                            facts
                                .scoped_sink_signatures
                                .insert((pkg.clone(), last.clone()), entry.clone());
                        }
                    }
                    None => {
                        if let Some((root, _)) = call.split_once('.') {
                            let last = call.rsplit('.').next().unwrap_or(call);
                            facts
                                .scoped_sink_signatures
                                .insert((root.to_string(), last.to_string()), entry.clone());
                        }
                        facts.sink_signatures.insert(call.clone(), entry.clone());
                        let last = call.rsplit('.').next().unwrap_or(call);
                        if last != call {
                            // Bare-wins alias rule: a dotted per-slot rule may
                            // replace the mechanical dotted alias but never a
                            // bare-owned entry (mirrors the spec seed).
                            let alias_owned_by_dotted = facts
                                .sink_signatures
                                .get(last)
                                .map(|cur| cur.call.contains('.'))
                                .unwrap_or(false);
                            if alias_owned_by_dotted {
                                facts
                                    .sink_signatures
                                    .insert(last.to_string(), entry.clone());
                            } else {
                                facts
                                    .sink_signatures
                                    .entry(last.to_string())
                                    .or_insert(entry.clone());
                            }
                        }
                    }
                }
            }
            LearnedFactEntry::LanguageIdorSink { call, keys, .. } => {
                let last = call.rsplit('.').next().unwrap_or(call).to_string();
                facts.idor_finder_sinks.insert(call.clone());
                facts.idor_finder_sinks.insert(last.clone());
                for k in keys {
                    facts.idor_keys.insert(k.clone());
                }
                let owned: Vec<String> = keys.clone();
                // Package-scoped finders (#242): `findOne`/`find`/`updateOne`
                // are no longer declared bare, so the signature the walker
                // arms with is the scoped one. The identity keys are a
                // property of the call name (which payload shape answers
                // "which record"), and `predicates` reads them off the
                // signature it matched, so they must land there too,
                // otherwise the scoped sink skips the IDOR shape gate and
                // silently drops every identity payload.
                for sig in facts.scoped_sink_signatures.values_mut() {
                    let sig_last = sig.call.rsplit('.').next().unwrap_or(sig.call.as_str());
                    if sig.call == *call || sig_last == last {
                        sig.idor_keys = owned.clone();
                    }
                }
                if let Some(sig) = facts.sink_signatures.get_mut(call) {
                    sig.idor_keys = owned.clone();
                }
                if last != *call
                    && let Some(sig) = facts.sink_signatures.get_mut(&last)
                {
                    sig.idor_keys = owned;
                }
            }
            LearnedFactEntry::LanguageSource {
                pattern, package, ..
            } => {
                // A package-scoped source must not widen to the whole
                // language: `only @acme/request's params` would otherwise seed
                // every file, which is the over-approximating half of #239 (a
                // taught fact that looks scoped and isn't). Until the reader
                // lands, record it where it can be inspected and keep the
                // language-wide set for unqualified entries only.
                match package {
                    Some(pkg) => {
                        facts.scoped_sources.insert((pkg.clone(), pattern.clone()));
                    }
                    None => {
                        config.sources.insert(pattern.clone());
                    }
                }
            }
            LearnedFactEntry::LanguageSanitizer {
                call,
                package,
                kind,
                guard_style,
                ..
            } => {
                super::sanitizer_scope::install_language_sanitizer(
                    config,
                    facts,
                    call,
                    package.as_deref(),
                    kind,
                    *guard_style,
                );
            }
            LearnedFactEntry::LanguagePropagator {
                call,
                tainted_arg,
                tainted_receiver,
                ..
            } => {
                let key = call.clone();
                let last = call.rsplit('.').next().unwrap_or(call).to_string();
                let args: Vec<usize> = match tainted_arg {
                    Some(idx) => vec![*idx],
                    None => Vec::new(),
                };
                // Consistent last-wins for every map: the final entry for a
                // key fully determines its arg slots AND its receiver-blocked
                // state. (Previously the alias was first-wins and the block
                // set was append-only, so a `tainted_receiver: false` entry
                // permanently poisoned the key even when a later `true` entry
                // should unblock it.)
                facts.propagators.insert(key.clone(), args.clone());
                facts.propagators.insert(last.clone(), args);
                let blocked = !*tainted_receiver;
                facts.propagator_blocks_receiver.insert(key, blocked);
                facts.propagator_blocks_receiver.insert(last, blocked);
            }
            LearnedFactEntry::LanguageSessionRoot { root, .. } => {
                facts.session_roots.insert(root.clone());
            }
            LearnedFactEntry::LanguageRoutePattern { language, pattern } => {
                let slot = facts.route_patterns.entry(language.clone()).or_default();
                if !slot.contains(pattern) {
                    slot.push(pattern.clone());
                }
            }
            _ => {}
        }
    }
}
