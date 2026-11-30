// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Svelte single-file component ([`LanguageSpec`](crate::spec::LanguageSpec)).
//!
//! A `.svelte` file is markup plus one or two `<script>` blocks, with the same
//! shape as a Vue SFC but different markup syntax: Svelte has no `<template>`
//! element (markup is implicit), so this spec always blanks outside the script
//! blocks ([`super::sfc::blank_scripts`]) instead of looking for a tag.
//!
//! Markup reaches the DOM unescaped through exactly two constructs:
//!
//! - `{@html expression}` - the raw-HTML tag;
//! - `innerHTML={expression}` on a plain HTML element - Svelte assigns the
//!   DOM property, which parses the string as markup. Its two-way spelling
//!   `bind:innerHTML={expression}` assigns the same property and is a write
//!   too, and `<svelte:element this="div" innerHTML={…}>` renders an element
//!   whenever `this` is a static tag name. A component (`<Widget
//!   innerHTML={…}>`, capitalised tag) receives a *prop* instead; that is not
//!   a sink unless the component renders it, and if it does the sink is its
//!   own `{@html}` which this spec already reports. A dynamic `this` may name
//!   a component, so it is treated as one.
//!
//! Everything else is escaped or inert: `{value}` interpolations, `{@render
//! snippet()}`, `{@const …}` and `{@debug …}` produce text or run code, not
//! markup. `{@render}` is the snippet render tag: its output is escaped like
//! any other value, so it must not be reported as a write.
//!
//! Reported spans are expressions, not rewritten code
//! ([`LanguageSpec::template_writes`](crate::spec::LanguageSpec::template_writes)):
//! the engine synthesizes the sink call in its IR after the script body, so
//! the write reads the values the script defined. Constructs inside
//! `<!-- … -->` comments are inert and are skipped.
//!
//! Svelte's reactive labels (`$: doubled = count * 2`), store references
//! (`$count`) and Svelte 5 runes (`$state(…)`) are ordinary JavaScript
//! identifiers, labelled statements and calls to the TSX grammar, so they
//! need no rewrite. A block with `lang="ts"` is TypeScript; anything else is
//! still parsed by the TSX grammar, which accepts JavaScript.
//!
//! Security vocabulary (sinks, sources, sanitizers) lives in
//! `frensense-packgen`; this file is mechanism only.

use std::borrow::Cow;

use crate::spec::TemplateBinding;

use super::family::{JsDialect, JsFamily};
use super::sfc::{
    blank_scripts, braced_end, comment_ranges, complement, find_bytes, in_ranges,
    script_body_ranges, starts_with_ci,
};
use super::sfc_bindings::assigned_bindings;

/// Marker that opens a Svelte raw-HTML tag, including its `{`.
const RAW_HTML: &[u8] = b"{@html";

/// The DOM property Svelte assigns when written as an element attribute.
const INNER_HTML: &[u8] = b"innerHTML";

/// Prefix of a two-way property binding (`bind:innerHTML={…}`).
const BIND: &[u8] = b"bind:";

/// A `.svelte` component whose script blocks are parsed with the TypeScript/TSX
/// grammar after its `preprocess` blanks the markup in place.
///
/// Registered by [`LanguageRegistry::with_default_specs`](crate::registry::LanguageRegistry::with_default_specs); consumers normally
/// reach it through the registry rather than constructing it.
#[derive(Debug)]
#[non_exhaustive]
pub struct SvelteSpec;

impl JsFamily for SvelteSpec {
    const DIALECT: JsDialect = JsDialect::Svelte;

    fn preprocess_source<'a>(&self, source: &'a str) -> Cow<'a, str> {
        blank_scripts(source)
    }

    fn template_writes_source(&self, source: &str) -> Vec<(usize, usize)> {
        let bytes = source.as_bytes();
        let scripts = script_body_ranges(bytes);
        let comments = comment_ranges(bytes, &complement(bytes.len(), &scripts));
        let mut writes = raw_html_writes(bytes, &scripts, &comments);
        writes.extend(prop_writes(bytes, &scripts, &comments));
        writes.sort_unstable();
        writes
    }

    /// The module-scope values the script assigns in a function or reactive
    /// label. The template is lowered after the script body, so reporting
    /// them makes its write read the assigned value instead of the
    /// declaration's initializer.
    fn template_bindings_source(&self, source: &str) -> Vec<TemplateBinding> {
        let blanked = blank_scripts(source);
        assigned_bindings(&blanked, &Self::DIALECT.language())
    }
}

/// Expression spans of every `{@html …}` tag, skipping scripts and comments.
///
/// The returned span is the expression only - the `{@html` marker, surrounding
/// whitespace and the closing `}` are excluded - because the engine overlays
/// exactly those bytes onto the blanked source and lowers them as one
/// expression.
fn raw_html_writes(
    bytes: &[u8],
    scripts: &[(usize, usize)],
    comments: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut writes = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !starts_with_ci(bytes.get(i..).unwrap_or_default(), "{@html") {
            i += 1;
            continue;
        }
        let marker_end = i + RAW_HTML.len();
        if in_ranges(scripts, i) || in_ranges(comments, i) {
            i = marker_end;
            continue;
        }
        // Whitespace is required between the tag and its expression, which
        // also rejects lookalikes such as `{@htmls}`.
        if !bytes.get(marker_end).is_some_and(u8::is_ascii_whitespace) {
            i = marker_end;
            continue;
        }
        let Some(close) = braced_end(bytes, i) else {
            break;
        };
        if let Some((start, end)) = trimmed_span(bytes, marker_end, close) {
            writes.push((start, end));
        }
        i = close + 1;
    }
    writes
}

/// Expression spans of `innerHTML={…}` on plain HTML elements.
///
/// Only an element write is a sink. A capitalised tag is a component: its
/// `innerHTML` attribute is a prop, and the raw-HTML decision belongs to that
/// component (`{@html}` inside it), not to the call site.
fn prop_writes(
    bytes: &[u8],
    scripts: &[(usize, usize)],
    comments: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut writes = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !starts_with_ci(bytes.get(i..).unwrap_or_default(), "innerHTML") {
            i += 1;
            continue;
        }
        let marker_end = i + INNER_HTML.len();
        let Some(attr_start) = attribute_start(bytes, i) else {
            i = marker_end;
            continue;
        };
        if bytes.get(marker_end).copied().is_some_and(is_word_byte)
            || in_ranges(scripts, i)
            || in_ranges(comments, i)
        {
            i = marker_end;
            continue;
        }
        let Some((tag_start, tag)) = element_tag_before(bytes, attr_start) else {
            i = marker_end;
            continue;
        };
        if !is_html_element(bytes, tag_start, tag, attr_start) {
            i = marker_end;
            continue;
        }
        // `innerHTML` must be followed by an `=` and a braced expression:
        // a static string value is not tainted, and a bare attribute is a
        // boolean property write with no markup.
        let Some(equals) = skip_spaces(bytes, marker_end) else {
            break;
        };
        if bytes.get(equals) != Some(&b'=') {
            i = marker_end;
            continue;
        }
        let Some(open) = skip_spaces(bytes, equals + 1) else {
            break;
        };
        if bytes.get(open) != Some(&b'{') {
            i = marker_end;
            continue;
        }
        let Some(close) = braced_end(bytes, open) else {
            break;
        };
        if let Some((start, end)) = trimmed_span(bytes, open + 1, close) {
            writes.push((start, end));
        }
        i = close + 1;
    }
    writes
}

/// The non-whitespace span between `start` and `end`, if any.
///
/// Trimming matters because the engine overlays exactly the reported bytes
/// and parses them as one expression: leading/trailing whitespace is fine,
/// but an empty span is not a write.
fn trimmed_span(bytes: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    let raw = bytes.get(start..end).unwrap_or_default();
    let first = raw.iter().position(|b| !b.is_ascii_whitespace())?;
    let last = raw.iter().rposition(|b| !b.is_ascii_whitespace())? + 1;
    (first < last).then_some((start + first, start + last))
}

/// First non-space index at or after `from`.
fn skip_spaces(bytes: &[u8], from: usize) -> Option<usize> {
    let rest = bytes.get(from..)?;
    let offset = rest.iter().position(|b| !b.is_ascii_whitespace())?;
    Some(from + offset)
}

/// Whether `byte` can continue an identifier/property name.
fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b':' | b'.')
}

/// Whether the token at `pos` starts at a word boundary.
fn is_word_start(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || !bytes.get(pos - 1).copied().is_some_and(is_word_byte)
}

/// The attribute the `innerHTML` token at `at` belongs to: the token itself,
/// or the whole `bind:innerHTML` when it is a two-way binding.
///
/// Both spellings assign the DOM property. `bind:` is only accepted as an
/// exact prefix at a word boundary, so `unbind:innerHTML` stays invisible.
fn attribute_start(bytes: &[u8], at: usize) -> Option<usize> {
    if is_word_start(bytes, at) {
        return Some(at);
    }
    let prefix = at.checked_sub(BIND.len())?;
    (bytes.get(prefix..at)?.eq_ignore_ascii_case(BIND) && is_word_start(bytes, prefix))
        .then_some(prefix)
}

/// The start of the tag name of the element whose opening `<` precedes `pos`,
/// and the name itself, if any.
fn element_tag_before(bytes: &[u8], pos: usize) -> Option<(usize, &[u8])> {
    let mut i = pos;
    while i > 0 {
        i -= 1;
        match bytes.get(i) {
            Some(b'>') => return None,
            Some(b'<') => {
                let rest = bytes.get(i + 1..pos)?;
                let rest = rest.strip_prefix(b"/").unwrap_or(rest);
                let rest = rest.strip_prefix(b"!").unwrap_or(rest);
                let skip = rest.iter().position(|b| !b.is_ascii_whitespace())?;
                let name_start = i + 1 + (pos - (i + 1) - rest.len()) + skip;
                let rest = rest.get(skip..)?;
                let end = rest
                    .iter()
                    .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'.')))
                    .unwrap_or(rest.len());
                return rest.get(..end).map(|tag| (name_start, tag));
            }
            _ => {}
        }
    }
    None
}

/// Whether `tag` is a plain HTML element rather than a component.
///
/// Svelte components are capitalised; HTML elements are lowercase.
/// `svelte:element` is the explicit "render an element" tag - but only when
/// its `this` is a static tag name: a dynamic `this` may hold a component.
fn is_html_element(bytes: &[u8], tag_start: usize, tag: &[u8], attr_at: usize) -> bool {
    if tag.eq_ignore_ascii_case(b"svelte:element") {
        return static_this_attribute(bytes, tag_start + tag.len(), attr_at);
    }
    tag.first().is_some_and(u8::is_ascii_lowercase) && !tag.starts_with(b"svelte:")
}

/// Whether `this` is bound to a static quoted tag name between `from` and
/// `to` - `<svelte:element this="div">` renders a `div`, while
/// `<svelte:element this={tag}>` may render a component.
fn static_this_attribute(bytes: &[u8], from: usize, to: usize) -> bool {
    let Some(region) = bytes.get(from..to) else {
        return false;
    };
    let mut i = 0;
    while let Some(rel) = find_bytes(region.get(i..).unwrap_or_default(), b"this") {
        let at = i + rel;
        i = at + "this".len();
        let inside_word = region.get(i).copied().is_some_and(is_word_byte)
            || region
                .get(at.wrapping_sub(1))
                .copied()
                .is_some_and(is_word_byte);
        if inside_word {
            continue;
        }
        let Some(eq) = skip_spaces(region, i) else {
            return false;
        };
        if region.get(eq) != Some(&b'=') {
            continue;
        }
        let Some(quote) = skip_spaces(region, eq + 1) else {
            return false;
        };
        if matches!(region.get(quote), Some(b'"' | b'\'')) {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "spec_svelte_tests.rs"]
mod tests;
