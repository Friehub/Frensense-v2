// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for Angular template discovery and component-field values.

use super::*;

const INLINE: &str = "import { Component } from '@angular/core'\nconst san: any = {}\n@Component({\n  selector: 'app-hero',\n  template: `<div [innerHTML]=\"san.bypassSecurityTrustHtml(process.argv[2])\"></div>`,\n})\nexport class HeroComponent {}\n";

#[test]
fn inline_template_is_found_with_its_body() {
    let templates = inline_templates(INLINE.as_bytes());
    assert_eq!(templates.len(), 1, "{templates:?}");
    let body = &INLINE[templates[0].body.0..templates[0].body.1];
    assert!(body.contains("[innerHTML]"));
    assert!(!body.contains("selector"));
}

#[test]
fn sanitized_bindings_are_lowered_but_are_not_writes() {
    let sanitized = "<div [innerHTML]=\"userInput\"></div>";
    let src = format!("@Component({{ template: `{sanitized}` }})\nexport class A {{}}\n",);
    let spans = inline_binding_spans(&src);
    assert_eq!(spans.len(), 1, "{spans:?}");
    assert_eq!(&src[spans[0].0..spans[0].1], "userInput");
}

#[test]
fn bypass_binding_is_reported_at_its_expression() {
    let spans = inline_binding_spans(INLINE);
    assert_eq!(spans.len(), 1, "{spans:?}");
    assert_eq!(
        &INLINE[spans[0].0..spans[0].1],
        "san.bypassSecurityTrustHtml(process.argv[2])"
    );
}

#[test]
fn blanking_keeps_offsets_and_removes_the_decorator() {
    let out = blank_component_decorators(INLINE);
    assert_eq!(out.len(), INLINE.len());
    assert!(!out.contains("@Component"));
    assert!(!out.contains("[innerHTML]"));
    assert!(out.contains("export class HeroComponent {}"));
    let spans = inline_binding_spans(INLINE);
    assert_eq!(out.as_bytes()[spans[0].1], b';');
}

#[test]
fn constructor_assignments_and_getters_supply_field_values() {
    let src = concat!(
        "@Component({ templateUrl: './hero.component.html' })\n",
        "export class HeroComponent {\n",
        "  raw = 'initial'\n",
        "  constructor(private san: any) {\n",
        "    this.raw = process.argv[2]\n",
        "  }\n",
        "  get html() {\n",
        "    return this.san.bypassSecurityTrustHtml(this.raw)\n",
        "  }\n",
        "}\n",
    );
    let fields = component_field_values(src, &tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into());
    let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["raw", "html"], "{fields:?}");
    assert_eq!(&src[fields[0].1 .0..fields[0].1 .1], "process.argv[2]");
    assert!(src[fields[1].1 .0..fields[1].1 .1].starts_with("this.san.bypassSecurityTrustHtml"));
}

#[test]
fn component_fields_bind_to_their_class_initializers() {
    let src = concat!(
        "import { Component } from '@angular/core'\n",
        "@Component({ template: `<div [innerHTML]=\"san.bypassSecurityTrustHtml(raw)\"></div>` })\n",
        "export class HeroComponent {\n",
        "  raw = process.argv[2]\n",
        "  title = 'hero'\n",
        "}\n",
        "@Component({ template: `<p></p>` })\n",
        "export class OtherComponent {\n",
        "  other = source\n",
        "}\n",
    );
    let fields = component_field_values(src, &tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into());
    let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["raw", "title", "other"], "{fields:?}");
    assert_eq!(&src[fields[0].1 .0..fields[0].1 .1], "process.argv[2]");
}

#[test]
fn template_url_is_not_an_inline_template() {
    let src =
        "@Component({ selector: 'x', templateUrl: './x.component.html' })\nexport class A {}\n";
    assert!(inline_templates(src.as_bytes()).is_empty());
    assert!(matches!(blank_component_decorators(src), Cow::Borrowed(_)));
}

#[test]
fn template_url_component_fields_are_still_exposed() {
    let src = concat!(
        "@Component({ templateUrl: './hero.component.html' })\n",
        "export class HeroComponent {\n",
        "  raw = process.argv[2]\n",
        "}\n",
    );
    let fields = component_field_values(src, &tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into());
    assert_eq!(fields.len(), 1, "{fields:?}");
    assert_eq!(fields[0].0, "raw");
    assert_eq!(&src[fields[0].1 .0..fields[0].1 .1], "process.argv[2]");
}

/// Angular metadata commonly uses single quotes for the template, so the
/// body's `"` attribute quotes need no escaping and the binding scanner can
/// read them exactly as it reads a backtick template.
#[test]
fn single_quoted_inline_template_is_scanned() {
    let src = "@Component({ selector: 'x', template: '<div [innerHTML]=\"san.bypassSecurityTrustHtml(v)\"></div>' })\nexport class A {}\n";
    let spans = inline_binding_spans(src);
    assert_eq!(spans.len(), 1, "{spans:?}");
    assert_eq!(
        &src[spans[0].0..spans[0].1],
        "san.bypassSecurityTrustHtml(v)"
    );
    let out = blank_component_decorators(src);
    assert_eq!(out.len(), src.len());
    assert!(!out.contains("[innerHTML]"), "the template must be blanked");
    assert_eq!(out.as_bytes()[spans[0].1], b';');
}

/// A double-quoted template escapes its attribute quotes (`\"`); the
/// scanner reads the escaped delimiter and still finds the binding.
#[test]
fn double_quoted_inline_template_is_scanned() {
    let src = concat!(
        "@Component({ selector: 'x', template: \"<div [innerHTML]=\\\"san.bypassSecurityTrustHtml(v)\\\"></div>\" })\n",
        "class A {}\n",
    );
    let spans = inline_binding_spans(src);
    assert_eq!(spans.len(), 1, "{spans:?}");
    assert_eq!(
        &src[spans[0].0..spans[0].1],
        "san.bypassSecurityTrustHtml(v)"
    );
    let out = blank_component_decorators(src);
    assert_eq!(out.len(), src.len());
    assert_eq!(out.as_bytes()[spans[0].1], b';');
}

/// A component usually receives its data in a method after a navigation, so
/// a `this.field = …` assignment there supplies the template's value.
#[test]
fn a_field_assigned_in_a_method_body_is_exposed() {
    let src = concat!(
        "@Component({ templateUrl: './hero.component.html' })\n",
        "export class HeroComponent {\n",
        "  raw = ''\n",
        "  load() {\n",
        "    if (this.on) { this.raw = process.argv[2] }\n",
        "  }\n",
        "}\n",
    );
    let fields = component_field_values(src, &tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into());
    assert_eq!(fields.len(), 1, "{fields:?}");
    assert_eq!(fields[0].0, "raw");
    assert_eq!(&src[fields[0].1 .0..fields[0].1 .1], "process.argv[2]");
}

#[test]
fn escaped_backtick_does_not_end_the_template() {
    let src = "@Component({ template: `<p>\\`x\\`</p><div [innerHTML]=\"san.bypassSecurityTrustHtml(v)\"></div>` })\nclass A {}\n";
    let templates = inline_templates(src.as_bytes());
    assert_eq!(templates.len(), 1);
    let body = &src[templates[0].body.0..templates[0].body.1];
    assert!(body.contains("bypassSecurityTrustHtml"));
}
