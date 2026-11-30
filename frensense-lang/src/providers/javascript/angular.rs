// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Angular template scanning shared by external templates and inline
//! `@Component({ template: … })` decorators.
//!
//! # Angular sanitizes markup bindings
//!
//! Angular runs every markup property binding through `DomSanitizer`:
//! `innerHTML`, `outerHTML` and `iframe.srcdoc` are all the HTML security
//! context (see Angular's `dom_security_schema.ts`), and interpolation is
//! escaped. A tainted value bound there is **not** XSS by itself, so it must
//! not be reported as a template write - that was the false positive this
//! module removes.
//!
//! The only way a template binding becomes unsafe is
//! `DomSanitizer.bypassSecurityTrust*`, which marks a value as trusted and
//! makes the binding set it verbatim. Those calls are declared as XSS sinks
//! in `frensense-packgen`, so the analysis reports the *bypass*, not the
//! binding. Bindings are therefore reported only when their own expression
//! contains a `bypassSecurityTrust…` call; the engine then lowers that
//! expression and the sink fires where the bypass happens.
//!
//! # Inline templates
//!
//! `@Component({ template: \`…\` })` keeps the markup inside a TypeScript
//! string. TypeScript's spec blanks such a decorator before parsing (the
//! class itself is untouched) and reports the bypass bindings inside its
//! template, so the same rule works for inline and external templates. The
//! template string is replaced by blanks, so its expressions need the
//! engine's overlay to become code.
//!
//! Security vocabulary (sinks, sources, sanitizers) lives in
//! `frensense-packgen`; this file is mechanism only.

use std::borrow::Cow;

use super::sfc::{blank_outside, comment_ranges, complement, find_bytes, in_ranges};

/// Property bindings that Angular would write to the DOM as markup.
const MARKUP_BINDINGS: &[&[u8]] = &[b"[innerHTML]", b"[outerHTML]", b"[srcdoc]"];

pub(super) use super::angular_fields::component_field_values;

/// How the attribute quotes around a binding's expression are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Quote {
    /// A plain `"expression"` or `'expression'`.
    Plain,
    /// `\"expression\"`: the quotes of a double-quoted inline template,
    /// escaped by the enclosing TypeScript string literal.
    Escaped,
}

/// Quoted markup bindings in `regions`, skipping `scripts` and `comments`.
///
/// A binding is `[innerHTML]="expression"` (single or double quotes). Its
/// span is the trimmed expression, so the engine can overlay and lower it.
#[must_use]
pub(super) fn binding_spans(
    bytes: &[u8],
    regions: &[(usize, usize)],
    scripts: &[(usize, usize)],
    comments: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    binding_spans_quoted(bytes, regions, scripts, comments, Quote::Plain)
}

/// [`binding_spans`] for a template whose attribute quotes are escaped.
#[must_use]
fn binding_spans_quoted(
    bytes: &[u8],
    regions: &[(usize, usize)],
    scripts: &[(usize, usize)],
    comments: &[(usize, usize)],
    quote: Quote,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for &(start, end) in regions {
        let mut i = start;
        while i < end {
            let Some(binding) = MARKUP_BINDINGS
                .iter()
                .find(|b| bytes.get(i..).is_some_and(|rest| rest.starts_with(*b)))
            else {
                i += 1;
                continue;
            };
            let marker_end = i + binding.len();
            if in_ranges(scripts, i) || in_ranges(comments, i) {
                i = marker_end;
                continue;
            }
            let Some(equals) = skip_spaces(bytes, marker_end, end) else {
                break;
            };
            if bytes.get(equals) != Some(&b'=') {
                i = marker_end;
                continue;
            }
            let Some(quote_at) = skip_spaces(bytes, equals + 1, end) else {
                break;
            };
            let Some((expr_start, raw_end, resume)) = quoted_value(bytes, quote_at, end, quote)
            else {
                i = marker_end;
                continue;
            };
            // An escaped quote inside the expression cannot be cut without
            // decoding it, which would move every later offset; skip rather
            // than report a span whose bytes are not a valid expression.
            let escaped_inside = quote == Quote::Escaped
                && bytes
                    .get(expr_start..raw_end)
                    .is_some_and(|expr| expr.contains(&b'\\'));
            if !escaped_inside {
                if let Some((start, end)) = trimmed_span(bytes, expr_start, raw_end) {
                    spans.push((start, end));
                }
            }
            i = resume;
        }
    }
    spans
}

/// One `@Component({ template: … })` decorator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InlineTemplate {
    /// The whole decorator call, `@` through its closing `)`.
    pub decorator: (usize, usize),
    /// The template literal's body, delimiters excluded.
    pub body: (usize, usize),
    /// The literal's delimiter, so a `"`-delimited body knows its attribute
    /// quotes are escaped.
    pub delimiter: u8,
}

/// Every inline-template decorator in a TypeScript file, in source order.
///
/// A backtick template holds the markup verbatim, and a single-quoted one
/// carries its attribute quotes as plain `"`, so both can be scanned by the
/// same reader. A double-quoted template escapes those quotes (`\"`), which
/// the binding scanner cannot see through, so it is not claimed.
#[must_use]
pub(super) fn inline_templates(bytes: &[u8]) -> Vec<InlineTemplate> {
    component_decorators(bytes)
        .into_iter()
        .filter_map(|decorator| {
            template_body(bytes, decorator).map(|(body, delimiter)| InlineTemplate {
                decorator,
                body,
                delimiter,
            })
        })
        .collect()
}

/// The span of every `@Component(…)` decorator, inline template or not.
///
/// External templates (`templateUrl`) need their component's fields too, so
/// this is broader than [`inline_templates`].
#[must_use]
pub(super) fn component_decorators(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut decorators = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes
            .get(i..)
            .is_some_and(|rest| rest.starts_with(b"@Component"))
        {
            i += 1;
            continue;
        }
        let after = i + "@Component".len();
        if bytes.get(after).copied().is_some_and(is_word_byte) {
            i = after;
            continue;
        }
        let Some(open) = skip_spaces(bytes, after, bytes.len()) else {
            break;
        };
        if bytes.get(open) != Some(&b'(') {
            i = after;
            continue;
        }
        let Some(close) = paren_end(bytes, open) else {
            break;
        };
        decorators.push((i, close + 1));
        i = close + 1;
    }
    decorators
}

/// The `(start, end)` of each markup binding in an inline template, in source
/// order.
///
/// Every binding is lowered even though most are sanitized: a binding that
/// reads a component field must reach the field's value, and a getter there
/// may be the call that bypasses the sanitizer. A binding with no bypass is
/// just a read, so it produces no finding.
#[must_use]
pub(super) fn inline_binding_spans(source: &str) -> Vec<(usize, usize)> {
    let bytes = source.as_bytes();
    let mut spans = Vec::new();
    for template in inline_templates(bytes) {
        let regions = [template.body];
        let comments = comment_ranges(bytes, &regions);
        let quote = if template.delimiter == b'"' {
            Quote::Escaped
        } else {
            Quote::Plain
        };
        spans.extend(binding_spans_quoted(bytes, &regions, &[], &comments, quote));
    }
    spans
}

/// The expression range of a value at `at`, its delimiter width and where
/// scanning resumes; `None` when `at` is not a quoted value of `quote`'s
/// shape.
fn quoted_value(
    bytes: &[u8],
    at: usize,
    end: usize,
    quote: Quote,
) -> Option<(usize, usize, usize)> {
    let (expr_start, delimiter, closer) = match quote {
        Quote::Plain => {
            let &q = bytes.get(at)?;
            if q != b'"' && q != b'\'' {
                return None;
            }
            (at + 1, 1, q)
        }
        Quote::Escaped => {
            if bytes.get(at..at + 2)? != b"\\\"" {
                return None;
            }
            (at + 2, 2, b'"')
        }
    };
    let rest = bytes.get(expr_start..end)?;
    let rel_end = match quote {
        Quote::Plain => rest.iter().position(|&b| b == closer)?,
        Quote::Escaped => rest.windows(2).position(|window| window == b"\\\"")?,
    };
    Some((
        expr_start,
        expr_start + rel_end,
        expr_start + rel_end + delimiter,
    ))
}

/// Blank every inline-template decorator in `source`.
///
/// The decorator call is executable only for its side effects on the class
/// metadata; the class body, imports and every other decorator stay verbatim.
/// Each binding that [`inline_binding_spans`] reports gets a `;` at its end
/// (inside the blanked decorator), so the overlaid expression becomes a
/// standalone statement - `expr;` - instead of running into the next one.
#[must_use]
pub(super) fn blank_component_decorators(source: &str) -> Cow<'_, str> {
    let bytes = source.as_bytes();
    let templates = inline_templates(bytes);
    if templates.is_empty() {
        return Cow::Borrowed(source);
    }
    let decorators: Vec<_> = templates.iter().map(|t| t.decorator).collect();
    let mut blanked = blank_outside(bytes, &complement(bytes.len(), &decorators)).into_bytes();
    for (_, end) in inline_binding_spans(source) {
        if let Some(byte) = blanked.get_mut(end) {
            *byte = b';';
        }
    }
    // Blanking only writes ASCII spaces and semicolons, so the lossy path
    // never has anything to replace; it avoids an infallible `expect`.
    Cow::Owned(String::from_utf8_lossy(&blanked).into_owned())
}

/// The template literal body of a component decorator and its delimiter, if
/// it has one.
fn template_body(bytes: &[u8], decorator: (usize, usize)) -> Option<((usize, usize), u8)> {
    let mut i = decorator.0;
    while i < decorator.1 {
        let rel = find_bytes(bytes.get(i..decorator.1)?, b"template")?;
        let token = i + rel;
        let after = token + "template".len();
        i = after;
        // `templateUrl` is not an inline template.
        if bytes.get(after).copied().is_some_and(is_word_byte) {
            continue;
        }
        let Some(colon) = skip_spaces(bytes, after, decorator.1) else {
            return None;
        };
        if bytes.get(colon) != Some(&b':') {
            continue;
        }
        let Some(open) = skip_spaces(bytes, colon + 1, decorator.1) else {
            return None;
        };
        let quote = *bytes.get(open)?;
        if quote != b'`' && quote != b'\'' && quote != b'"' {
            return None;
        }
        let close = quoted_end(bytes, open, quote)?;
        return Some(((open + 1, close), quote));
    }
    None
}

/// Index of the `)` closing the `(` at `open`, honouring strings and nesting.
fn paren_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote = 0u8;
    let mut i = open;
    while let Some(&byte) = bytes.get(i) {
        if quote != 0 {
            if byte == b'\\' {
                i += 2;
                continue;
            }
            if byte == quote {
                quote = 0;
            }
        } else {
            match byte {
                b'\'' | b'"' | b'`' => quote = byte,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Index of the delimiter closing the one at `open`.
fn quoted_end(bytes: &[u8], open: usize, delimiter: u8) -> Option<usize> {
    let mut i = open + 1;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'\\' {
            i += 2;
            continue;
        }
        if byte == delimiter {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// First non-space index between `from` and `end`.
fn skip_spaces(bytes: &[u8], from: usize, end: usize) -> Option<usize> {
    let rest = bytes.get(from..end)?;
    let offset = rest.iter().position(|b| !b.is_ascii_whitespace())?;
    Some(from + offset)
}

/// The non-whitespace span between `start` and `end`, if any.
fn trimmed_span(bytes: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    let raw = bytes.get(start..end).unwrap_or_default();
    let first = raw.iter().position(|b| !b.is_ascii_whitespace())?;
    let last = raw.iter().rposition(|b| !b.is_ascii_whitespace())? + 1;
    (first < last).then_some((start + first, start + last))
}

/// Whether `byte` can continue an identifier.
///
/// Punctuation is deliberately excluded: it separates `template` from its
/// `:`, so a boundary check on this predicate does not read `template:` as
/// `template` followed by a name character.
fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[cfg(test)]
#[path = "angular_tests.rs"]
mod tests;
