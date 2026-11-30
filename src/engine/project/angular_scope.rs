// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Angular component scope for template lowering.
//!
//! A template reads its component instance's fields, and those live in the
//! component class (`*.component.ts` for an external template, the decorated
//! class itself for an inline one). Lowering the template alone leaves every
//! field reference unbound, so a sanitizer bypass that reads a field cannot
//! link to the value the class assigned.
//!
//! The class only names defaults, though: an `@Input()` field is filled by the
//! parent's `<app-hero [raw]="…">` and a constructor parameter property by the
//! `new HeroComponent(…)` call site. [`super::angular_graph`] supplies both,
//! and this module hands the combined scope to the lowering.

use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::scan::{FileReport, ProgramBuilder};
use frensense_lang::spec::TemplateBinding;
use frensense_lang::spec_for_path;
use std::path::Path;

use super::angular_graph::{Graph, ScannedSource};

/// Index the scanned sources for the component graph.
pub(super) fn graph(sources: &[ScannedSource]) -> Graph<'_> {
    Graph::new(sources)
}

/// Lower `file` with the fields its component class declares and the values
/// its parents and construction sites supply.
pub(super) fn add_file<'a>(
    builder: &mut ProgramBuilder<'a>,
    file: &'a ScannedSource,
    facts: &FactTable,
    graph: &Graph<'_>,
) -> FileReport {
    let (path, source, ext) = file;
    let scope = component_scope(path, source, graph);
    let companion = scope
        .as_ref()
        .map(|(text, bindings)| (text.as_str(), bindings.as_slice()));
    builder.add_file_with_companion(path, source, ext, Some(facts), companion)
}

/// The component scope for a file, when it is an Angular template or a class
/// with an inline one.
///
/// The returned text starts with the component's own source (which the spans
/// index) followed by every file that contributes a value.
fn component_scope(
    path: &str,
    source: &str,
    graph: &Graph<'_>,
) -> Option<(String, Vec<TemplateBinding>)> {
    let (component, spec_path) = if path.ends_with("component.html") {
        let sibling = sibling_component(path)?;
        let text = graph
            .source_text(&sibling)
            .map(str::to_string)
            .or_else(|| std::fs::read_to_string(&sibling).ok())?;
        (text, sibling)
    } else if source.contains("@Component") {
        (source.to_string(), path.to_string())
    } else {
        return None;
    };
    let spec = spec_for_path(Path::new(&spec_path))?;
    let fields = spec.template_bindings(&component);
    let (scope, bindings) = graph.widen(&component, fields);
    (!bindings.is_empty()).then_some((scope, bindings))
}

/// The sibling TypeScript file of an external template.
fn sibling_component(path: &str) -> Option<String> {
    path.strip_suffix("component.html")
        .map(|base| format!("{base}component.ts"))
}
