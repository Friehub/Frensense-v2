// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The corpus `[frensense]` block syntax and its recognized keys.

use super::metadata::comment_bodies;

pub(crate) const CORPUS_METADATA_HEADER_LINES: usize = 30;

macro_rules! corpus_fields {
    ($($variant:ident => $key:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum CorpusField {
            $($variant),+
        }

        impl CorpusField {
            pub(crate) const KEYS: &'static [&'static str] = &[$($key),+];

            pub(crate) fn from_key(key: &str) -> Option<Self> {
                match key {
                    $($key => Some(Self::$variant),)+
                    _ => None,
                }
            }

            pub(crate) const fn key(self) -> &'static str {
                match self {
                    $(Self::$variant => $key,)+
                }
            }
        }
    };
}

corpus_fields! {
    Observation => "observation",
    Impact => "impact",
    Improvement => "improvement",
    Cwe => "cwe",
    Cvss => "cvss",
    Owasp => "owasp",
    Severity => "severity",
    CheckRule => "check-rule",
    WrapMax => "wrap-max",
    UnboundedProduct => "unbounded-product",
    Package => "package",
    Guard => "guard",
    RequireArgKey => "require-arg-key",
    CheckCall => "check-call",
    Class => "class",
    Purpose => "purpose",
    Shape => "shape",
    Source => "source",
    SourceCall => "source-call",
    Propagator => "propagator",
    Origin => "origin",
    Expect => "expect",
    Sanitizer => "sanitizer",
    SanitizedArgs => "sanitized-args",
    Policy => "policy",
    Tier => "tier",
    Status => "status",
    WeakCall => "weak-call",
}

pub(crate) const CORPUS_METADATA_KEYS: &[&str] = CorpusField::KEYS;

#[derive(Debug)]
pub(crate) struct CorpusBlock {
    pub(crate) entries: Vec<(String, String, usize)>,
}

impl CorpusBlock {
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(entry_key, _, _)| entry_key == key)
            .map(|(_, value, _)| value.as_str())
    }

    pub(crate) fn get_field(&self, field: CorpusField) -> Option<&str> {
        self.get(field.key())
    }
}

/// Parse the first metadata block, retaining unknown keys for lint diagnostics.
///
/// The marker is searched across the file so lint can report a block after the
/// allowed header window. Entries are limited to `head_lines`, matching the
/// bundle reader's behavior.
pub(crate) fn parse_corpus_block(
    source: &str,
    ext: &str,
    head_lines: usize,
) -> (Option<CorpusBlock>, Option<usize>) {
    let bodies = comment_bodies(source, ext, usize::MAX);
    let Some(marker) = bodies
        .iter()
        .find(|(_, body)| body == "[frensense]")
        .map(|(line, _)| *line)
    else {
        return (None, None);
    };
    if marker > head_lines {
        return (None, Some(marker));
    }

    let mut block = CorpusBlock {
        entries: Vec::new(),
    };
    let mut previous = marker;
    for (line_no, body) in bodies.into_iter().filter(|(line, _)| *line > marker) {
        if line_no > head_lines || line_no != previous + 1 {
            break;
        }
        previous = line_no;
        if let Some((key, value)) = body.split_once(':') {
            let value = value.trim();
            if !value.is_empty() {
                block
                    .entries
                    .push((key.trim().to_ascii_lowercase(), value.to_string(), line_no));
            }
        }
    }
    (Some(block), Some(marker))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_entries_stop_at_header_limit() {
        let last_allowed = format!(
            "{}// [frensense]\n// check-call: run\n",
            "// filler\n".repeat(CORPUS_METADATA_HEADER_LINES - 2)
        );
        let (block, marker) = parse_corpus_block(&last_allowed, "ts", CORPUS_METADATA_HEADER_LINES);
        assert_eq!(marker, Some(CORPUS_METADATA_HEADER_LINES - 1));
        assert_eq!(
            block.unwrap().get_field(CorpusField::CheckCall),
            Some("run")
        );

        let first_excluded = format!(
            "{}// [frensense]\n// check-call: run\n",
            "// filler\n".repeat(CORPUS_METADATA_HEADER_LINES - 1)
        );
        let (block, marker) =
            parse_corpus_block(&first_excluded, "ts", CORPUS_METADATA_HEADER_LINES);
        assert_eq!(marker, Some(CORPUS_METADATA_HEADER_LINES));
        assert_eq!(block.unwrap().get_field(CorpusField::CheckCall), None);
    }
}
