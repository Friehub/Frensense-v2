// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The values an Angular child component receives from the files that use it.
//!
//! A component class only names its defaults. What its template actually
//! renders depends on the parent:
//!
//! ```ignore
//! <app-hero [raw]="req.query.q"></app-hero>
//! ```
//!
//! or on the code that constructs it:
//!
//! ```ignore
//! export class HeroComponent {
//!   constructor(private san: DomSanitizer, private raw: string) {}
//! }
//! new HeroComponent(san, req.query.q)
//! ```
//!
//! An `@Input()` field and a constructor parameter property have no value in
//! the child's own source (a benign initializer or none at all), so a
//! sanitizer bypass in the child's template links to that default and the flow
//! from the parent is lost. This module indexes every scanned file once - the
//! `[field]="expr"` bindings of each element tag, and the arguments of each
//! `new Class(…)` - and answers, per component, which values its fields
//! actually receive.
//!
//! The returned spans index the returned text: the component's own source
//! followed by each contributing file. The engine lowers that text in the
//! component's module scope, so the assignments are in scope for the
//! template's bindings. A parent binding is an expression in the *parent's*
//! scope (`[raw]="user.bio"`), so the parent component's own field values for
//! the names it reads are reported too - and when those values are themselves
//! bound by the parent's parent, the chain is followed until a component
//! repeats.
//!
//! The scans are textual and conservative: a binding needs a quoted
//! `[field]="expr"` attribute of an element whose tag is exactly the
//! selector, and a constructor argument needs `new Component(…)`.

use super::angular_syntax::{
    Span, class_name_of, construction_sites, element_bindings, identifiers, parameter_properties,
    selector_of, sibling_component,
};
use frensense_lang::spec::TemplateBinding;
use frensense_lang::spec_for_path;
use std::collections::BTreeMap;
use std::path::Path;

/// A source the scan already read: its path, text and extension.
pub(super) type ScannedSource = (String, String, String);

/// A `[field]="expr"` binding found in a scanned file.
#[derive(Debug)]
struct Use {
    /// Index into the scanned sources.
    source: usize,
    field: String,
    span: (usize, usize),
}

/// A `new Class(…)` site found in a scanned file.
#[derive(Debug)]
struct Construction {
    source: usize,
    args: Vec<(usize, usize)>,
}

/// Parent bindings and construction sites, indexed once per scan.
#[derive(Debug)]
pub(super) struct Graph<'a> {
    sources: &'a [ScannedSource],
    /// Element tag → its property bindings.
    bindings: BTreeMap<String, Vec<Use>>,
    /// Class name → its construction sites.
    constructions: BTreeMap<String, Vec<Construction>>,
}

impl<'a> Graph<'a> {
    /// Index the scanned sources. One pass, O(total source bytes).
    pub(super) fn new(sources: &'a [ScannedSource]) -> Self {
        let mut bindings: BTreeMap<String, Vec<Use>> = BTreeMap::new();
        let mut constructions: BTreeMap<String, Vec<Construction>> = BTreeMap::new();
        for (source, (_, text, _)) in sources.iter().enumerate() {
            for (tag, field, span) in element_bindings(text) {
                bindings.entry(tag).or_default().push(Use {
                    source,
                    field,
                    span,
                });
            }
            for (class, args) in construction_sites(text) {
                constructions
                    .entry(class)
                    .or_default()
                    .push(Construction { source, args });
            }
        }
        Self {
            sources,
            bindings,
            constructions,
        }
    }

    /// The text of a scanned source, for a caller that needs a file the graph
    /// has already seen.
    pub(super) fn source_text(&self, path: &str) -> Option<&str> {
        self.sources
            .iter()
            .find(|(scanned, _, _)| scanned == path)
            .map(|(_, text, _)| text.as_str())
    }

    /// The component's field values widened with what its parents and
    /// construction sites supply.
    ///
    /// `fields` are the component class's own values and come back first, so a
    /// parent binding or constructor argument overrides a default when the
    /// same name appears again.
    pub(super) fn widen(
        &self,
        source: &str,
        fields: Vec<TemplateBinding>,
    ) -> (String, Vec<TemplateBinding>) {
        let mut scope = Contributing::new(source, self.sources);
        let names: Vec<String> = fields.iter().map(|(name, _)| name.clone()).collect();
        let mut extra: Vec<TemplateBinding> = Vec::new();
        if let Some(selector) = selector_of(source) {
            for binding in self.bindings.get(&selector).into_iter().flatten() {
                if !names.iter().any(|name| name == &binding.field) {
                    continue;
                }
                let mut seen = Vec::new();
                for (component_source, (name, span)) in
                    self.parent_fields(binding.source, binding.span, &names, &mut seen)
                {
                    let at = scope.append(component_source);
                    extra.push((name, shift(span, at)));
                }
                let at = scope.append(binding.source);
                extra.push((binding.field.clone(), shift(binding.span, at)));
            }
        }
        if let Some(class) = class_name_of(source) {
            let parameters = parameter_properties(source);
            for site in self.constructions.get(&class).into_iter().flatten() {
                let at = scope.append(site.source);
                for (name, index) in &parameters {
                    if let Some(span) = site.args.get(*index) {
                        extra.push((name.clone(), shift(*span, at)));
                    }
                }
            }
        }
        let mut all = fields;
        all.extend(extra);
        (scope.finish(), all)
    }

    /// The values a parent component's fields carry for the identifiers a
    /// binding expression reads, including what *its* parents supply those
    /// fields.
    ///
    /// Names the child already defines are skipped: the child's class is the
    /// one its template reads. The returned source index is the file the
    /// span belongs to, so a chain of components contributes the source that
    /// holds each value.
    fn parent_fields(
        &self,
        template_source: usize,
        span: (usize, usize),
        child_names: &[String],
        seen: &mut Vec<usize>,
    ) -> Vec<(usize, TemplateBinding)> {
        let Some((component_source, spec_path)) = self.parent_component(template_source) else {
            return Vec::new();
        };
        let Some(spec) = spec_for_path(Path::new(&spec_path)) else {
            return Vec::new();
        };
        let Some(component) = self.sources.get(component_source).map(|(_, text, _)| text) else {
            return Vec::new();
        };
        let mentioned = self
            .sources
            .get(template_source)
            .and_then(|(_, text, _)| text.get(span.0..span.1))
            .map(identifiers)
            .unwrap_or_default();
        let mut out: Vec<(usize, TemplateBinding)> = spec
            .template_bindings(component)
            .into_iter()
            .filter(|(name, _)| {
                mentioned.iter().any(|seen| seen == name)
                    && !child_names.iter().any(|own| own == name)
            })
            .map(|(name, span)| (component_source, (name, span)))
            .collect();
        // A value the parent's class carries can itself come from the
        // grandparent's template (`<app-root [url]="cfg.url">` supplies the
        // parent's `url`), so follow the chain until a component repeats.
        if seen.contains(&component_source) {
            return out;
        }
        seen.push(component_source);
        if let Some(selector) = selector_of(component) {
            for binding in self.bindings.get(&selector).into_iter().flatten() {
                if !mentioned.iter().any(|name| name == &binding.field) {
                    continue;
                }
                out.push((binding.source, (binding.field.clone(), binding.span)));
                out.extend(self.parent_fields(binding.source, binding.span, &mentioned, seen));
            }
        }
        out
    }

    /// The parent component's source index and the path that selects its spec.
    fn parent_component(&self, template_source: usize) -> Option<(usize, String)> {
        let (path, _, _) = self.sources.get(template_source)?;
        if !path.ends_with(".html") {
            return Some((template_source, path.clone()));
        }
        let sibling = sibling_component(path)?;
        let index = self
            .sources
            .iter()
            .position(|(scanned, _, _)| scanned == &sibling)?;
        Some((index, sibling))
    }
}

/// The scope text under construction: the component's source plus every file
/// appended once, with the offset each one starts at.
struct Contributing<'a> {
    text: String,
    sources: &'a [ScannedSource],
    appended: Vec<(usize, usize)>,
}

impl<'a> Contributing<'a> {
    fn new(source: &str, sources: &'a [ScannedSource]) -> Self {
        Self {
            text: source.to_string(),
            sources,
            appended: Vec::new(),
        }
    }

    /// Append a scanned source once, returning the offset its bytes start at.
    fn append(&mut self, index: usize) -> usize {
        if let Some((_, at)) = self.appended.iter().find(|(seen, _)| *seen == index) {
            return *at;
        }
        let at = self.text.len() + 1;
        self.text.push('\n');
        if let Some((_, source, _)) = self.sources.get(index) {
            self.text.push_str(source);
        }
        self.appended.push((index, at));
        at
    }

    fn finish(self) -> String {
        self.text
    }
}

fn shift(span: Span, base: usize) -> Span {
    (span.0 + base, span.1 + base)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, text: &str) -> ScannedSource {
        (path.to_string(), text.to_string(), "ts".to_string())
    }

    #[test]
    fn a_parent_binding_reaches_the_child_field() {
        let child = "@Component({ selector: 'app-hero', template: `<div [innerHTML]=\"html\"></div>` })\nexport class HeroComponent {\n  raw = ''\n  get html() { return this.san.bypassSecurityTrustHtml(this.raw) }\n}\n";
        let parent = "@Component({ selector: 'app-root', template: `<app-hero [raw]=\"req.query.q\"></app-hero>` })\nexport class AppComponent {}\n";
        let sources = vec![
            source("hero.component.ts", child),
            source("app.component.ts", parent),
        ];
        let graph = Graph::new(&sources);
        let own = spec_for_path(Path::new("hero.component.ts"))
            .expect("TypeScript spec")
            .template_bindings(child);
        let (scope, bindings) = graph.widen(child, own);
        assert!(
            bindings
                .iter()
                .any(|(name, span)| name == "raw"
                    && scope.get(span.0..span.1) == Some("req.query.q")),
            "parent binding must supply raw: {bindings:?}"
        );
    }

    /// A value supplied one level up passes through a middle component's
    /// field to the child: `app-root -> root -> hero`.
    #[test]
    fn a_grandparent_binding_reaches_the_child_field() {
        let child = "@Component({ selector: 'app-hero', template: `<div [innerHTML]=\"html\"></div>` })\nexport class HeroComponent {\n  raw = ''\n  get html() { return this.san.bypassSecurityTrustHtml(this.raw) }\n}\n";
        let middle = "@Component({ selector: 'app-root', template: `<app-hero [raw]=\"this.url\"></app-hero>` })\nexport class RootComponent {\n  url = ''\n}\n";
        let top = "@Component({ selector: 'app-shell', template: `<app-root [url]=\"req.query.q\"></app-root>` })\nexport class ShellComponent {}\n";
        let sources = vec![
            source("hero.component.ts", child),
            source("root.component.ts", middle),
            source("shell.component.ts", top),
        ];
        let graph = Graph::new(&sources);
        let own = spec_for_path(Path::new("hero.component.ts"))
            .expect("TypeScript spec")
            .template_bindings(child);
        let (scope, bindings) = graph.widen(child, own);
        // `raw` reads the middle component's `url`, which the grandparent
        // supplies; the value and the middle default are both in scope, the
        // later binding winning.
        assert!(
            bindings
                .iter()
                .any(|(name, span)| name == "url"
                    && scope.get(span.0..span.1) == Some("req.query.q")),
            "grandparent binding must supply the middle field: {bindings:?}"
        );
    }

    /// A constructor parameter property takes its value from the argument at
    /// the `new` site.
    #[test]
    fn a_constructor_argument_reaches_the_parameter_property() {
        let child = "@Component({ selector: 'app-hero', templateUrl: './hero.component.html' })\nexport class HeroComponent {\n  constructor(private san: any, private raw: string) {}\n}\n";
        let main = "const hero = new HeroComponent(san, req.query.q)\n";
        let sources = vec![source("hero.component.ts", child), source("main.ts", main)];
        let graph = Graph::new(&sources);
        let (scope, bindings) = graph.widen(child, Vec::new());
        let raw = bindings
            .iter()
            .find(|(name, _)| name == "raw")
            .expect("construction argument must supply raw");
        assert_eq!(&scope[raw.1.0..raw.1.1], "req.query.q");
    }
}
