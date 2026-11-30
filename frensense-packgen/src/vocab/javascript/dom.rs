// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Browser DOM vocabulary: the values the page itself hands to a component.
//!
//! Server-side request vocabulary (`req.query`, `c.req.param`, …) says nothing
//! about a browser bundle. A Vue/Svelte/Angular component reads the URL, the
//! referrer or a cookie, and those values are attacker-controlled in exactly
//! the same way: the attacker chooses the link the victim opens. Without this
//! list a template sink (`{@html x}`, `bind:innerHTML={x}`, Angular's
//! `bypassSecurityTrustHtml` in a `[innerHTML]` binding) has no reachable
//! source at all, so DOM XSS in a component was invisible.
//!
//! Only reads are listed. `location.href` is a source *and* a redirect sink
//! (see [`super::core`]), and registering it here would mark the sink's own
//! value reads as attacker input; `location.hash`/`search`/`pathname` have no
//! writer role and cover the navigation surfaces an XSS payload travels on.
//!
//! The patterns are member paths: the engine reconstructs the receiver chain
//! (`window.location.search`) and matches it exactly, or as the prefix of a
//! longer path (`document.referrer.length`). Both the bare (`location.search`)
//! and window-qualified (`window.location.search`) spellings are listed
//! because they are different chains, not different spellings of one.

/// Attacker-controlled values read from the browser's own environment.
pub(super) static DOM_SOURCE_PATTERNS: &[&str] = &[
    // The address bar. A payload arrives in the query string or the fragment.
    "location.hash",
    "location.search",
    "window.location.hash",
    "window.location.search",
    "document.location.hash",
    "document.location.search",
    // Document metadata a page can read: the full URL, the referring page,
    // and the cookie jar (set from a sibling/subdomain or by script).
    "document.URL",
    "document.documentURI",
    "document.baseURI",
    "document.referrer",
    "document.cookie",
    // `window.name` survives cross-origin navigation and is attacker-settable.
    "window.name",
];

#[cfg(test)]
mod tests {
    use super::*;

    use frensense_engine::analysis::taint::config::TaintConfig;
    use frensense_engine::analysis::taint::engine::BackwardVerdict;
    use frensense_engine::analysis::taint::facts::{apply_language_entries, FactTable};
    use frensense_engine::scan::scan_file;

    /// Install the default pack exactly as the scan frontend does: language
    /// groups first, then a scan of a JS-family file.
    fn installed() -> (TaintConfig, FactTable) {
        let entries = crate::default_pack_entries();
        let mut config = TaintConfig::default();
        let mut facts = FactTable::default();
        apply_language_entries(
            &mut config,
            &mut facts,
            &entries,
            &["javascript", "typescript"],
        );
        (config, facts)
    }

    /// Every DOM pattern is installed in both JS-family fact tables.
    #[test]
    fn every_dom_pattern_reaches_the_fact_table() {
        let (_, facts) = installed();
        for language in ["javascript", "typescript"] {
            let sources = facts.language_sources(language).expect("language sources");
            for pattern in DOM_SOURCE_PATTERNS {
                assert!(
                    sources.contains(*pattern),
                    "{pattern} missing from {language}"
                );
            }
        }
    }

    /// The vocabulary is only useful if the sink still reaches it: scan a
    /// component the way the CLI does, with the default pack's facts.
    fn alerts(path: &str, source: &str, ext: &str) -> usize {
        let (config, facts) = installed();
        let result = scan_file(path, source, ext, &config, &facts);
        result
            .findings
            .iter()
            .filter(|f| f.verdict == BackwardVerdict::Vulnerable)
            .count()
    }

    /// A Svelte `{@html}` writing a URL value read in `<script>`.
    #[test]
    fn svelte_raw_html_write_reaches_a_dom_source() {
        let src = "<script lang=\"ts\">\n  let raw = document.referrer\n</script>\n{@html raw}\n";
        assert!(alerts("a.svelte", src, "svelte") > 0);
    }

    /// `bind:innerHTML` is the same property assignment as `innerHTML=`.
    #[test]
    fn svelte_bound_inner_html_reaches_a_dom_source() {
        let src =
            "<script lang=\"ts\">\n  const raw = window.location.search\n</script>\n<div bind:innerHTML={raw}></div>\n";
        assert!(alerts("a.svelte", src, "svelte") > 0);
    }

    /// `<svelte:element this="div">` renders a real element.
    #[test]
    fn svelte_dynamic_element_reaches_a_dom_source() {
        let src = "<script lang=\"ts\">\n  const raw = req.query.q\n</script>\n<svelte:element this=\"div\" innerHTML={raw} />\n";
        assert!(alerts("a.svelte", src, "svelte") > 0);
    }

    /// Angular sanitizes `[innerHTML]`, so the finding belongs to the bypass;
    /// a single-quoted inline template must still be read.
    #[test]
    fn angular_inline_template_reaches_a_dom_source() {
        let src = concat!(
            "import { Component } from '@angular/core'\n",
            "@Component({ template: '<div [innerHTML]=\"san.bypassSecurityTrustHtml(raw)\"></div>' })\n",
            "export class HeroComponent {\n",
            "  raw = location.search\n",
            "}\n",
        );
        assert!(alerts("hero.component.ts", src, "ts") > 0);
    }

    /// A sanitized write is not a finding: the vocabulary must not turn the
    /// escaping idiom into a false positive.
    #[test]
    fn a_sanitized_write_stays_silent() {
        let src = "<script lang=\"ts\">\n  const raw = DOMPurify.sanitize(document.referrer)\n</script>\n{@html raw}\n";
        assert_eq!(alerts("a.svelte", src, "svelte"), 0);
    }
}
