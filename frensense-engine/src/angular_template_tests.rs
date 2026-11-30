// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Regression: an Angular template reads the component instance, so a field
//! used inside a sanitizer-bypass binding must link to the value the class
//! assigned (initializer, constructor assignment or getter) instead of an
//! empty module binding.

use crate::analysis::forward::ProgramSvfg;
use crate::analysis::taint::config::TaintConfig;
use crate::analysis::taint::engine::{BackwardTaintEngine, BackwardVerdict};
use crate::harness::{lower_source, lower_source_detailed};
use crate::ir::function::{FunctionIR, Instruction};
use frensense_lang::spec::TemplateBinding;
use rustc_hash::FxHashMap;

/// Findings that carry `process.argv[2]` into an Angular sanitizer bypass.
fn tainted_bypasses(fns: FxHashMap<String, FunctionIR>) -> usize {
    let owned: Vec<FunctionIR> = fns.into_values().collect();
    let mut statics: FxHashMap<String, &FunctionIR> = FxHashMap::default();
    for ir in &owned {
        statics.insert(ir.name.clone(), ir);
    }
    let mut config = TaintConfig::default();
    config.sources.insert("process.argv.2".into());
    config.sinks.insert("bypassSecurityTrustHtml".into());
    let prog = ProgramSvfg::new(&statics, &config);
    let mut engine = BackwardTaintEngine::new(&prog, &config);
    engine.run();
    engine
        .findings
        .iter()
        .filter(|f| f.verdict == BackwardVerdict::Vulnerable)
        .count()
}

fn companion_bindings(ts: &str) -> Vec<TemplateBinding> {
    let spec = frensense_lang::spec_for_path(std::path::Path::new("hero.component.ts"))
        .expect("TypeScript spec");
    spec.template_bindings(ts)
}

/// Lower an external template against its sibling component source.
fn external_template(html: &str, ts: &str) -> FxHashMap<String, FunctionIR> {
    let bindings = companion_bindings(ts);
    assert!(!bindings.is_empty(), "companion must expose fields: {ts}");
    lower_source_detailed(
        "hero.component.html",
        html,
        "component.html",
        None,
        Some((ts, &bindings)),
    )
    .expect("template must lower")
    .0
}

#[test]
fn external_template_links_companion_component_fields() {
    let html = "<div [innerHTML]=\"san.bypassSecurityTrustHtml(raw)\"></div>\n";
    let ts = concat!(
        "@Component({ templateUrl: './hero.component.html' })\n",
        "export class HeroComponent {\n",
        "  raw = process.argv[2]\n",
        "}\n",
    );
    assert!(
        tainted_bypasses(external_template(html, ts)) > 0,
        "the companion field must reach the template bypass"
    );
}

#[test]
fn external_template_links_constructor_field_and_getter() {
    let html = "<div [innerHTML]=\"html\"></div>\n";
    let ts = concat!(
        "@Component({ templateUrl: './hero.component.html' })\n",
        "export class HeroComponent {\n",
        "  constructor() { this.raw = process.argv[2]; }\n",
        "  get html() { return this.san.bypassSecurityTrustHtml(this.raw); }\n",
        "}\n",
    );
    assert!(
        tainted_bypasses(external_template(html, ts)) > 0,
        "a constructor-assigned field must reach the bypass through the getter"
    );
}

#[test]
fn angular_inline_template_links_component_fields() {
    let src = concat!(
        "import { Component } from '@angular/core'\n",
        "// FIXTURE: an inline Angular template whose bypass reads a field.\n",
        "@Component({ template: `<div [innerHTML]=\"san.bypassSecurityTrustHtml(raw)\"></div>` })\n",
        "export class HeroComponent {\n",
        "  raw = process.argv[2]\n",
        "}\n",
    );
    let fns = lower_source("probe.ts", src, "ts").expect("component must lower");
    assert!(tainted_bypasses(fns) > 0, "the field must reach the bypass");
}

#[test]
fn angular_inline_template_links_constructor_field_and_getter() {
    let src = concat!(
        "@Component({ template: `<div [innerHTML]=\"html\"></div>` })\n",
        "export class HeroComponent {\n",
        "  constructor() { this.raw = process.argv[2]; }\n",
        "  get html() { return this.san.bypassSecurityTrustHtml(this.raw); }\n",
        "}\n",
    );
    let fns = lower_source("probe.ts", src, "ts").expect("component must lower");
    assert!(
        tainted_bypasses(fns) > 0,
        "a constructor-assigned field must reach the bypass through the getter"
    );
}

/// A field value is appended to the template text, so reporting its span would
/// point at an offset the file does not contain.
#[test]
fn appended_field_spans_do_not_escape_the_template() {
    let html = "<div [innerHTML]=\"html\"></div>\n";
    let ts = concat!(
        "@Component({ templateUrl: './hero.component.html' })\n",
        "export class HeroComponent {\n",
        "  constructor() { this.raw = process.argv[2]; }\n",
        "  get html() { return this.san.bypassSecurityTrustHtml(this.raw); }\n",
        "}\n",
    );
    let limit = html.len();
    let binding = html.find("\"html\"").expect("binding") + 1;
    let irs = external_template(html, ts);
    for ir in irs.values() {
        for meta in ir.var_metadata.values() {
            if let Some((start, end)) = meta.byte_range {
                assert!(
                    end <= limit,
                    "variable span {start}..{end} points into appended text"
                );
            }
        }
        for block in ir.blocks.values() {
            for instruction in &block.instructions {
                if let Instruction::StoreField {
                    span: Some((start, end)),
                    ..
                } = instruction
                {
                    assert!(
                        *end <= limit,
                        "field write span {start}..{end} points into appended text"
                    );
                }
            }
        }
    }
    assert!(
        irs.values().any(|ir| ir.var_metadata.values().any(|meta| {
            meta.byte_range
                .is_some_and(|(start, end)| start == binding && end == binding + 4)
        })),
        "a sink must be anchored at the binding that reads the field"
    );
}
