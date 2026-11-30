// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Textual readers for the Angular sources the component graph indexes.
//!
//! Nothing here resolves types: a binding is a quoted `[field]="expr"`
//! attribute of a tag whose name is exactly a component selector, a
//! construction is `new Class(…)`, and a parameter property is a constructor
//! parameter introduced by an access modifier. That is enough to find the
//! value a child field receives without a TypeScript compiler.

/// Where an expression starts and ends in its source.
pub(super) type Span = (usize, usize);

/// A `<tag [field]="expr">` binding: the tag, the field and the expression.
pub(super) type ElementBinding = (String, String, Span);

/// One `new Class(…)`: the class and its arguments, in order.
pub(super) type Construction = (String, Vec<Span>);

pub(super) fn element_bindings(source: &str) -> Vec<ElementBinding> {
    let bytes = source.as_bytes();
    let mut bindings = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) != Some(&b'<') {
            i += 1;
            continue;
        }
        let after = i + 1;
        if matches!(bytes.get(after), Some(b'/') | Some(b'!') | Some(b'?')) {
            i = after;
            continue;
        }
        let Some(start) = skip_spaces(bytes, after) else {
            break;
        };
        let Some(name_end) = source
            .get(start..)
            .and_then(|rest| {
                rest.find(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | ':' | '.')))
            })
            .map(|rel| start + rel)
        else {
            break;
        };
        if name_end == start {
            i = after;
            continue;
        }
        let Some(close) = tag_end(bytes, name_end) else {
            break;
        };
        let tag = source.get(start..name_end).unwrap_or_default();
        for (field, span) in attribute_bindings(source, name_end, close) {
            bindings.push((tag.to_string(), field, span));
        }
        i = close + 1;
    }
    bindings
}

/// The quoted `[field]="expr"` attributes between `start` and `end`.
fn attribute_bindings(source: &str, start: usize, end: usize) -> Vec<(String, Span)> {
    let bytes = source.as_bytes();
    let mut bindings = Vec::new();
    let mut i = start;
    while i < end {
        let Some(bracket) = source.get(i..end).and_then(|rest| rest.find('[')) else {
            break;
        };
        let open = i + bracket;
        let Some(close_rel) = source.get(open + 1..end).and_then(|rest| rest.find(']')) else {
            break;
        };
        let close = open + 1 + close_rel;
        let name = source.get(open + 1..close).unwrap_or_default().trim();
        i = close + 1;
        if name.is_empty() {
            continue;
        }
        let Some(equals) = skip_spaces(bytes, close + 1) else {
            break;
        };
        if bytes.get(equals) != Some(&b'=') {
            continue;
        }
        let Some(quote) = skip_spaces(bytes, equals + 1) else {
            break;
        };
        let &delimiter = match bytes.get(quote) {
            Some(byte) if *byte == b'"' || *byte == b'\'' => byte,
            _ => continue,
        };
        let Some(value_rel) = source
            .get(quote + 1..end)
            .and_then(|rest| rest.find(delimiter as char))
        else {
            break;
        };
        let value_end = quote + 1 + value_rel;
        if let Some(span) = trimmed(source, quote + 1, value_end) {
            bindings.push((name.to_string(), span));
        }
        i = value_end + 1;
    }
    bindings
}

/// Every `new Class(…)` site in a source, with each argument's span.
pub(super) fn construction_sites(source: &str) -> Vec<Construction> {
    let mut sites = Vec::new();
    let mut from = 0;
    while let Some(rel) = source.get(from..).and_then(|rest| rest.find("new ")) {
        let at = from + rel;
        from = at + 4;
        if source
            .get(at.wrapping_sub(1)..at)
            .is_some_and(|b| b.as_bytes().first().is_some_and(|b| is_ident_byte(*b)))
        {
            continue;
        }
        let Some(name_start) = skip_spaces(source.as_bytes(), at + 3) else {
            break;
        };
        let Some(name_end) = source
            .get(name_start..)
            .and_then(|rest| rest.find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$'))))
            .map(|rel| name_start + rel)
        else {
            break;
        };
        if name_end == name_start {
            continue;
        }
        let Some(open) = skip_spaces(source.as_bytes(), name_end) else {
            break;
        };
        if source.as_bytes().get(open) != Some(&b'(') {
            continue;
        }
        let Some(close) = matching(source.as_bytes(), open, b'(', b')') else {
            break;
        };
        let class = source.get(name_start..name_end).unwrap_or_default();
        sites.push((class.to_string(), split_arguments(source, open + 1, close)));
        from = close + 1;
    }
    sites
}

/// The `selector` a component declares (`selector: 'app-hero'`), reduced to
/// its element name.
pub(super) fn selector_of(source: &str) -> Option<String> {
    let at = word_at(source, "selector")?;
    let bytes = source.as_bytes();
    let colon = skip_spaces(bytes, at + "selector".len())?;
    if bytes.get(colon) != Some(&b':') {
        return None;
    }
    let quote = skip_spaces(bytes, colon + 1)?;
    let &delimiter = bytes.get(quote)?;
    if delimiter != b'"' && delimiter != b'\'' {
        return None;
    }
    let end = source
        .get(quote + 1..)?
        .find(delimiter as char)
        .map(|rel| quote + 1 + rel)?;
    let value = source.get(quote + 1..end)?.trim();
    let tag = value.split(',').next()?.split('[').next()?.trim();
    (!tag.is_empty()).then(|| tag.to_string())
}

/// The class name that owns the component decorator.
pub(super) fn class_name_of(source: &str) -> Option<String> {
    let mut from = 0;
    while let Some(rel) = source.get(from..)?.find("class") {
        let at = from + rel;
        from = at + "class".len();
        if source
            .get(at.wrapping_sub(1)..at)
            .is_some_and(|b| b.as_bytes().first().is_some_and(|b| is_ident_byte(*b)))
        {
            continue;
        }
        let bytes = source.as_bytes();
        let start = skip_spaces(bytes, at + "class".len())?;
        let end = source
            .get(start..)?
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .map(|rel| start + rel)?;
        if end > start {
            return source.get(start..end).map(str::to_string);
        }
    }
    None
}

/// Constructor parameter properties, as `(field name, parameter index)`.
///
/// A parameter with an accessibility or `readonly` modifier declares and
/// assigns a field with no statement, so it has no other trace in the class.
pub(super) fn parameter_properties(source: &str) -> Vec<(String, usize)> {
    let Some(at) = word_at(source, "constructor") else {
        return Vec::new();
    };
    let bytes = source.as_bytes();
    let Some(open) = skip_spaces(bytes, at + "constructor".len()) else {
        return Vec::new();
    };
    if bytes.get(open) != Some(&b'(') {
        return Vec::new();
    }
    let Some(close) = matching(bytes, open, b'(', b')') else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for (index, (start, end)) in split_arguments(source, open + 1, close).iter().enumerate() {
        let Some(parameter) = source.get(*start..*end) else {
            continue;
        };
        if let Some(name) = parameter_property_name(parameter) {
            fields.push((name, index));
        }
    }
    fields
}

/// The field name of one constructor parameter, when it is a parameter
/// property (`private raw: string`, `readonly raw = ''`).
fn parameter_property_name(parameter: &str) -> Option<String> {
    let mut rest = parameter.trim_start();
    let mut is_property = false;
    while let Some(modifier) = ["private", "public", "protected", "readonly"]
        .into_iter()
        .find(|modifier| starts_with_word(rest, modifier))
    {
        is_property = true;
        rest = rest.get(modifier.len()..)?.trim_start();
    }
    if !is_property {
        return None;
    }
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
        .collect();
    (!name.is_empty()).then_some(name)
}

/// Every identifier in `text`.
pub(super) fn identifiers(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .filter(|word| !word.is_empty() && word.chars().next().is_some_and(|c| c.is_alphabetic()))
        .map(str::to_string)
        .collect()
}

/// The first whole-word occurrence of `word`.
fn word_at(text: &str, word: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(rel) = text.get(from..)?.find(word) {
        let at = from + rel;
        from = at + word.len();
        let before = text.as_bytes().get(at.wrapping_sub(1)).copied();
        let after = text.as_bytes().get(from).copied();
        let boundary = |byte: Option<u8>| byte.is_none_or(|byte| !is_ident_byte(byte));
        if boundary(before) && boundary(after) {
            return Some(at);
        }
    }
    None
}

/// Whether `text` starts with `word` followed by a boundary.
fn starts_with_word(text: &str, word: &str) -> bool {
    match text.strip_prefix(word) {
        Some(rest) => rest
            .chars()
            .next()
            .is_none_or(|next| !(next.is_alphanumeric() || next == '_' || next == '$')),
        None => false,
    }
}

/// Split `(start, end)` into the top-level comma-separated argument spans.
fn split_arguments(source: &str, start: usize, end: usize) -> Vec<Span> {
    let bytes = source.as_bytes();
    let mut spans = Vec::new();
    let mut depth = 0usize;
    let mut quote = 0u8;
    let mut argument = start;
    let mut i = start;
    while i < end {
        let Some(&byte) = bytes.get(i) else {
            break;
        };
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
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    spans.push((argument, i));
                    argument = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if source
        .get(argument..end)
        .is_some_and(|rest| !rest.trim().is_empty())
    {
        spans.push((argument, end));
    }
    spans
        .into_iter()
        .filter_map(|(start, end)| trimmed(source, start, end))
        .collect()
}

/// Index of the `>` closing the tag whose attributes start at `from`,
/// honouring quoted attribute values.
fn tag_end(bytes: &[u8], from: usize) -> Option<usize> {
    let mut quote = 0u8;
    let mut i = from;
    while let Some(&byte) = bytes.get(i) {
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else {
            match byte {
                b'"' | b'\'' => quote = byte,
                b'>' => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Index of the delimiter closing the one at `open`.
fn matching(bytes: &[u8], open: usize, opening: u8, closing: u8) -> Option<usize> {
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
                _ if byte == opening => depth += 1,
                _ if byte == closing => {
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

/// First non-space index at or after `from`.
fn skip_spaces(bytes: &[u8], from: usize) -> Option<usize> {
    let rest = bytes.get(from..)?;
    let offset = rest.iter().position(|byte| !byte.is_ascii_whitespace())?;
    Some(from + offset)
}

/// The non-whitespace span between `start` and `end`, if any.
fn trimmed(source: &str, start: usize, end: usize) -> Option<Span> {
    let raw = source.get(start..end)?;
    let first = raw.find(|c: char| !c.is_whitespace())?;
    let last = raw.trim_end().len();
    (first < last).then_some((start + first, start + last))
}

/// The sibling TypeScript file of an external component template.
pub(super) fn sibling_component(path: &str) -> Option<String> {
    path.strip_suffix("component.html")
        .map(|base| format!("{base}component.ts"))
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_and_class_are_read_from_the_decorator() {
        let ts = "@Component({ selector: 'app-hero', templateUrl: './hero.component.html' })\nexport class HeroComponent {}\n";
        assert_eq!(selector_of(ts).as_deref(), Some("app-hero"));
        assert_eq!(class_name_of(ts).as_deref(), Some("HeroComponent"));
    }

    #[test]
    fn parameter_properties_name_their_fields() {
        let ts = "export class HeroComponent {\n  constructor(private san: any, public readonly raw: string, title = 'x') {}\n}\n";
        assert_eq!(
            parameter_properties(ts),
            vec![("san".to_string(), 0), ("raw".to_string(), 1)]
        );
    }

    #[test]
    fn only_quoted_property_bindings_are_recorded() {
        let html = "<div class=\"a\" [innerHTML]=\"html\"></div>\n<app-hero [raw]='req.query.q' (click)=\"go()\"></app-hero>\n";
        let found = element_bindings(html);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].0, "div");
        assert_eq!(found[0].1, "innerHTML");
        assert_eq!(&html[found[0].2.0..found[0].2.1], "html");
        assert_eq!(found[1].0, "app-hero");
        assert_eq!(found[1].1, "raw");
        assert_eq!(&html[found[1].2.0..found[1].2.1], "req.query.q");
    }

    #[test]
    fn construction_arguments_keep_their_spans() {
        let ts = "new HeroComponent(san, make(1, 2), req.query.q)\n";
        let sites = construction_sites(ts);
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].0, "HeroComponent");
        assert_eq!(sites[0].1.len(), 3, "{:?}", sites[0].1);
        let last = sites[0].1[2];
        assert_eq!(&ts[last.0..last.1], "req.query.q");
    }
}
