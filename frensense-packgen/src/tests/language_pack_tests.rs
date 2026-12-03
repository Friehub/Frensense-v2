// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

/// Phase 6.2d/6.3d/6.5 sole-source contract: lang no longer declares
/// any provider or structural knowledge (those trait methods are
/// deleted), so the generator's static vocabularies are the only
/// source. For every vocabulary the bare [`tables_from_exts`] seed
/// yields empty source/sink/sanitizer sets and empty provider tables,
/// and installing that vocabulary's pack sections via
/// [`apply_language_entries`] is what populates all of them - with
/// exactly the static values the vocabulary declares (the structural
/// tables are covered by [`default_pack_is_the_sole_source_of_the_vacated_tables`]).
#[test]
fn language_pack_entries_are_the_sole_source_of_provider_knowledge() {
    use crate::role_map::sink_role_for_label;

    // One canonical extension per language key (the bare seed is
    // empty since Phase 6.5; the extension only names the language's
    // spec the pack sections are keyed by).
    fn ext_for(language: &str) -> &str {
        match language {
            "typescript" => "ts",
            "javascript" => "js",
            "python" => "py",
            "rust" => "rs",
            other => other, // c, go
        }
    }

    for v in vocab::all_vocab() {
        let lang = v.language;

        // 1. Bare spec seed: nothing provider-shaped.
        let (bare_config, bare_facts) = tables_from_exts([ext_for(lang)]);
        assert!(
            bare_config.sources.is_empty(),
            "spec seeds sources for {lang}"
        );
        assert!(bare_config.sinks.is_empty(), "spec seeds sinks for {lang}");
        assert!(
            bare_config.sanitizers.is_empty(),
            "spec seeds sanitizers for {lang}"
        );
        assert!(
            bare_facts.sink_signatures.is_empty(),
            "spec seeds sink_signatures for {lang}"
        );
        assert!(
            bare_facts.receiver_roles.is_empty(),
            "spec seeds receiver_roles for {lang}"
        );
        assert!(
            bare_facts.verb_sinks.is_empty(),
            "spec seeds verb_sinks for {lang}"
        );
        assert!(
            bare_facts.client_roots.is_empty(),
            "spec seeds client_roots for {lang}"
        );
        assert!(
            bare_facts.idor_finder_sinks.is_empty(),
            "spec seeds idor_finder_sinks for {lang}"
        );
        assert!(
            bare_facts.idor_keys.is_empty(),
            "spec seeds idor_keys for {lang}"
        );
        assert!(
            bare_facts.session_roots.is_empty(),
            "spec seeds session_roots for {lang}"
        );
        assert!(
            bare_facts.sanitizer_facts.is_empty(),
            "spec seeds sanitizer_facts for {lang}"
        );
        assert!(
            bare_facts.propagators.is_empty(),
            "spec seeds propagators for {lang}"
        );
        assert!(
            bare_facts.propagator_blocks_receiver.is_empty(),
            "spec seeds propagator_blocks_receiver for {lang}"
        );
        assert!(
            bare_facts.route_patterns.is_empty(),
            "spec seeds route_patterns for {lang}"
        );

        // 2. Installing this vocabulary's pack sections is the only
        //    source, and it lands exactly the static values.
        let entries = vocab::entries_for_static(v);
        let mut config = TaintConfig::default();
        let mut facts = FactTable::default();
        apply_language_entries(&mut config, &mut facts, &entries, &[lang]);

        // Provider vocabulary is language-keyed, never flat: a bare call
        // name is not portable between languages (`create` is a Rust
        // `File::create` and a JS `prisma.model.create`), so the install
        // must leave the language-agnostic config empty and file the
        // values under this language only.
        assert!(
            config.sources.is_empty() && config.sinks.is_empty(),
            "pack install must not publish {lang}'s sources/sinks to the shared name space"
        );

        let expected_sources: std::collections::BTreeSet<String> = v
            .source_patterns
            .iter()
            .chain(v.request_param_names.iter())
            .map(|p| (*p).to_string())
            .collect();
        let actual_sources: std::collections::BTreeSet<String> = facts
            .language_sources(lang)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        assert_eq!(
            actual_sources, expected_sources,
            "sources differ for {lang}"
        );

        // Every declared unqualified name shape owns a last-segment key
        // in the language section: role names, per-slot rules and IDOR
        // finders. Package-scoped framework sinks are keyed by
        // `(package, call)` instead - they never arm a bare name, so an
        // IDOR finder that moved to a scoped fact (#242) no longer owns
        // a language-section key.
        let scoped_bare: std::collections::BTreeSet<String> = v
            .package_scoped_sinks
            .iter()
            .map(|(call, _, _, _)| call.rsplit('.').next().unwrap_or(call).to_string())
            .collect();
        // A name that is still declared unqualified keeps its language
        // key even when a scoped row also names it (Go's exec/query).
        let unscoped_bare: std::collections::BTreeSet<String> = v
            .sink_names
            .iter()
            .map(|(call, _)| *call)
            .chain(v.sink_signatures.iter().map(|(call, _, _)| *call))
            .map(|call| call.rsplit('.').next().unwrap_or(call).to_string())
            .collect();
        let expected_sinks: std::collections::BTreeSet<String> = v
            .sink_names
            .iter()
            .map(|(call, _)| *call)
            .chain(v.sink_signatures.iter().map(|(call, _, _)| *call))
            .chain(v.idor_sinks.iter().map(|(call, _)| *call))
            .map(|call| call.rsplit('.').next().unwrap_or(call).to_string())
            .filter(|call| unscoped_bare.contains(call) || !scoped_bare.contains(call))
            .collect();
        let actual_sinks: std::collections::BTreeSet<String> = facts
            .lang_sink_signatures
            .get(lang)
            .map(|section| {
                section
                    .keys()
                    .map(|call| call.rsplit('.').next().unwrap_or(call).to_string())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(actual_sinks, expected_sinks, "sinks differ for {lang}");

        let expected_sanitizers: std::collections::BTreeSet<String> =
            v.sanitizer_names.iter().map(|s| (*s).to_string()).collect();
        let actual_sanitizers: std::collections::BTreeSet<String> =
            config.sanitizers.iter().cloned().collect();
        assert_eq!(
            actual_sanitizers, expected_sanitizers,
            "sanitizers differ for {lang}"
        );

        assert!(
            facts
                .lang_sink_signatures
                .get(lang)
                .is_some_and(|s| !s.is_empty()),
            "pack install must populate the {lang} sink signatures"
        );
        assert!(
            !facts.sanitizer_facts.is_empty(),
            "pack install must populate sanitizer_facts for {lang}"
        );

        // 3. Spot-check the sink signatures the pack installed: every
        //    vocabulary sink name resolves under its full path with
        //    the mapped role, every per-slot rule keeps its slots, and
        //    the last segment resolves to some signature (bare-wins
        //    rule: a dotted entry's last segment may carry a different
        //    role when a bare entry owns the shared name).
        for (call, label) in v.sink_names {
            let last = call.rsplit('.').next().unwrap_or(call);
            let sig = facts
                .sink_signature(call)
                .unwrap_or_else(|| panic!("{call} must be a sink for {lang}"));
            assert_eq!(
                sig.role,
                sink_role_for_label(*label),
                "role for {call} ({lang})"
            );
            assert!(
                facts.sink_signature(last).is_some(),
                "last-segment alias for {call} ({lang}) must resolve"
            );
        }
        for (call, slots, binding_safe) in v.sink_signatures {
            let sig = facts
                .sink_signature(call)
                .unwrap_or_else(|| panic!("{call} must have a signature for {lang}"));
            let expected_slots: std::collections::BTreeSet<usize> = slots.iter().copied().collect();
            let actual_slots: std::collections::BTreeSet<usize> =
                sig.dangerous_args.iter().copied().collect();
            assert_eq!(
                actual_slots, expected_slots,
                "dangerous args for {call} ({lang})"
            );
            assert_eq!(
                sig.binding_args_safe, *binding_safe,
                "binding safety for {call} ({lang})"
            );
        }
        for (call, keys) in v.idor_sinks {
            assert!(
                facts.is_idor_finder_sink(call),
                "{call} must be an IDOR finder sink for {lang}"
            );
            for key in keys.iter() {
                assert!(
                    facts.is_idor_key(key),
                    "{key} must be an identity key for {lang}"
                );
            }
        }
        for root in v.session_roots {
            assert!(
                facts.session_roots.contains(*root),
                "{root} must be a session root for {lang}"
            );
        }
        for prop in v.propagators {
            assert!(
                facts.propagators.contains_key(prop.call),
                "{} must be a propagator for {lang}",
                prop.call
            );
        }

        // Route patterns: the pack must carry exactly what the
        // vocabulary declares, keyed by language name.
        let expected: Vec<String> = v.route_patterns.iter().map(|p| (*p).to_string()).collect();
        let actual = facts.route_patterns.get(lang).cloned().unwrap_or_default();
        assert_eq!(actual, expected, "route_patterns differ for {lang}");

        // Ambiguous verbs (Phase 6.6): this language's pack-declared
        // verb list arms receiver gating while its dotted sink
        // entries install - `verb_sinks` and `client_roots` must hold
        // exactly the dotted sinks whose last segment is one of them
        // (the bare spec seed stays empty; step 1 asserted that).
        // Verb arming has two paths since Phase F1: dotted client
        // entries arm (root, verb) pairs AND a bare ambiguous sink
        // name arms verb-gating on itself (an unqualified bare verb
        // matches nothing by name alone - `is_sink_call_scoped`).
        // A name is receiver-gated when either it is a declared
        // ambiguous verb, or this language never declares it bare: a
        // dotted declaration publishes a bare shadow of its last
        // segment, and a shadow with no bare declaration behind it
        // (`yaml.load`, `res.send`) must not arm every receiver in the
        // program by name alone.
        let bare_names: std::collections::BTreeSet<&str> = v
            .sink_names
            .iter()
            .filter(|(call, _)| !call.contains('.'))
            .map(|(call, _)| *call)
            .collect();
        let gated = |call: &str| {
            let last = call.rsplit('.').next().unwrap_or(call);
            v.ambiguous_verbs.contains(&last) || !bare_names.contains(last)
        };
        let expected_verbs: std::collections::BTreeSet<String> = v
            .sink_names
            .iter()
            .filter(|(call, _)| gated(call))
            .map(|(call, _)| call.rsplit('.').next().unwrap_or(call).to_string())
            .collect();
        let expected_roots: std::collections::BTreeSet<String> = v
            .sink_names
            .iter()
            .filter(|(call, _)| {
                let last = call.rsplit('.').next().unwrap_or(call);
                last != *call && gated(call)
            })
            .map(|(call, _)| call.split('.').next().unwrap_or(call).to_string())
            .collect();
        let actual_verbs: std::collections::BTreeSet<String> =
            facts.verb_sinks.iter().cloned().collect();
        let actual_roots: std::collections::BTreeSet<String> =
            facts.client_roots.iter().cloned().collect();
        assert_eq!(actual_verbs, expected_verbs, "verb_sinks differ for {lang}");
        assert_eq!(
            actual_roots, expected_roots,
            "client_roots differ for {lang}"
        );
    }
}

/// Framework knowledge ships in both JS packs and is package-qualified: a
/// scoped sink installs under `(javascript|typescript, package)`, so it fires
/// only when the call's import origin resolves to that package. A bare
/// `LanguageSink` for the same call would match it anywhere, which is the
/// duplicate this keeps out.
#[test]
fn framework_facts_are_package_scoped_in_both_js_packs() {
    let entries = crate::default_pack_entries();
    let scoped = |lang: &str, package: &str, call: &str| {
        entries.iter().any(|e| {
            matches!(
                e,
                LearnedFactEntry::LanguageSinkSlots {
                    language,
                    call: entry_call,
                    package: Some(entry_package),
                    ..
                } if language.as_str() == lang
                    && entry_call == call
                    && entry_package == package
            )
        })
    };
    let bare = |call: &str| {
        entries.iter().any(|e| {
            matches!(e, LearnedFactEntry::LanguageSink { call: entry_call, .. } if entry_call == call)
        })
    };

    for lang in ["javascript", "typescript"] {
        for (package, call) in [
            ("svelte/internal", "set_inner_html"),
            ("svelte/internal/client", "set_inner_html"),
            ("@sveltejs/kit", "setHeaders"),
            ("next/server", "NextResponse.redirect"),
            ("next/cache", "revalidatePath"),
            ("@nestjs/mongoose", "find"),
        ] {
            assert!(
                scoped(lang, package, call),
                "{lang}: expected a `{call}` sink scoped to `{package}`"
            );
        }
    }

    for call in ["set_inner_html", "setHeaders"] {
        assert!(
            !bare(call),
            "`{call}` must stay package-scoped, not a bare language sink"
        );
    }
}
