// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The `[frensense]` advisory block as lint reads it.
//!
//! The comment reader is the bundler's own (`extract::metadata::comment_bodies`),
//! so lint and the build cannot disagree about which lines are advisory -
//! including the HTML-comment form a template writes. Unknown keys are kept so
//! they can be reported.

#[derive(Debug)]
pub(super) struct Block {
    pub(super) entries: Vec<(String, String, usize)>,
}

impl Block {
    pub(super) fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, v, _)| v.as_str())
    }
}

/// Parse the `[frensense]` block the way the bundler does (first 30 lines,
/// comment lines only, ends at the first non-comment line), but keep unknown
/// keys so they can be reported.
///
/// The comment reader is the bundler's own ([`comment_bodies`]), so lint and
/// the build cannot disagree about which lines are advisory - including the
/// HTML-comment form a template writes.
pub(super) fn parse_block(source: &str, ext: &str) -> (Option<Block>, Option<usize>) {
    // The marker is looked for in the whole file so a *late* block can be
    // reported as late (S013); only the first 30 lines are read as entries.
    let bodies = crate::extract::metadata::comment_bodies(source, ext, usize::MAX);
    let Some(marker) = bodies
        .iter()
        .find(|(_, body)| body == "[frensense]")
        .map(|(line, _)| *line)
    else {
        return (None, None);
    };
    // A marker outside the first 30 lines is reported as late (S013), not as
    // a block with no entries: the bundler ignores everything below line 30,
    // so the family would silently ship without its metadata.
    if marker > 30 {
        return (None, Some(marker));
    }
    let mut block = Block {
        entries: Vec::new(),
    };
    let mut previous = marker;
    for (line_no, body) in bodies.into_iter().filter(|(line, _)| *line > marker) {
        if line_no > 30 {
            break;
        }
        // Code between two advisory lines ends the block.
        if line_no != previous + 1 {
            break;
        }
        previous = line_no;
        if let Some((k, v)) = body.split_once(':') {
            let v = v.trim();
            if !v.is_empty() {
                block
                    .entries
                    .push((k.trim().to_ascii_lowercase(), v.to_string(), line_no));
            }
        }
    }
    (Some(block), Some(marker))
}
