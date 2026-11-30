// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for Svelte markup scanning: writes, bindings and blanking.

use super::*;
use crate::spec::LanguageSpec;

const SVELTE: &str = "<script lang=\"ts\">\n  let name = 'world'\n</script>\n\n<h1>Hello {name}</h1>\n\n<style>\n  h1 { color: red; }\n</style>\n";

#[test]
fn blanking_preserves_length_offsets_and_names() {
    let out = SvelteSpec.preprocess(SVELTE);
    assert_eq!(out.len(), SVELTE.len());
    let code = SVELTE.find("let name").unwrap();
    assert_eq!(
        &out[code..code + "let name = 'world'".len()],
        "let name = 'world'"
    );
    assert!(!out.contains("<h1>"));
    assert!(!out.contains("color"));
    assert_eq!(out.matches('\n').count(), SVELTE.matches('\n').count());
}

#[test]
fn markup_only_component_is_blanked() {
    let src = "{#if ok}\n  <p>{value}</p>\n{/if}\n";
    let out = SvelteSpec.preprocess(src);
    assert_eq!(out.len(), src.len());
    assert!(out.bytes().all(|b| b == b' ' || b == b'\n'));
}

#[test]
fn raw_html_reports_only_its_expression() {
    let src = "<script>let html = x</script>\n{@html html}\n";
    let writes = SvelteSpec.template_writes(src);
    assert_eq!(writes.len(), 1, "one write: {writes:?}");
    assert_eq!(&src[writes[0].0..writes[0].1], "html");
}

#[test]
fn escaped_interpolation_is_not_a_write() {
    let src = "<p>{name}</p>\n{#if ok}{value}{/if}\n";
    assert!(SvelteSpec.template_writes(src).is_empty());
}

/// `{@render}` renders a snippet through Svelte's escaping path; the
/// snippet's own `{@html}`, if any, is where a write is reported.
#[test]
fn render_tag_is_not_a_write() {
    let src = "<script>import { children } from 'svelte'</script>\n{@render children()}\n{@render fallback?.()}\n";
    assert!(SvelteSpec.template_writes(src).is_empty());
}

#[test]
fn inner_html_on_an_element_is_a_write() {
    let src = "<div innerHTML={markup}></div>\n";
    let writes = SvelteSpec.template_writes(src);
    assert_eq!(writes.len(), 1, "one write: {writes:?}");
    assert_eq!(&src[writes[0].0..writes[0].1], "markup");
}

#[test]
fn inner_html_on_a_component_is_not_a_write() {
    let src = "<Widget innerHTML={markup} />\n<svelte:element this={tag} innerHTML={x} />\n";
    assert!(SvelteSpec.template_writes(src).is_empty());
}

/// `bind:innerHTML` assigns the same DOM property as `innerHTML=`.
#[test]
fn bind_inner_html_is_a_write() {
    let src = "<div bind:innerHTML={markup}></div>\n";
    let writes = SvelteSpec.template_writes(src);
    assert_eq!(writes.len(), 1, "one write: {writes:?}");
    assert_eq!(&src[writes[0].0..writes[0].1], "markup");
}

#[test]
fn bind_inner_html_on_a_component_is_not_a_write() {
    let src = "<Widget bind:innerHTML={markup} />\n";
    assert!(SvelteSpec.template_writes(src).is_empty());
}

/// A static `this` makes `svelte:element` a real element.
#[test]
fn svelte_element_with_a_static_tag_is_a_write() {
    let src = "<svelte:element this=\"div\" innerHTML={markup}></svelte:element>\n";
    let writes = SvelteSpec.template_writes(src);
    assert_eq!(writes.len(), 1, "one write: {writes:?}");
    assert_eq!(&src[writes[0].0..writes[0].1], "markup");
}

/// A role attribute named `this` on another namespace is not the tag name.
#[test]
fn other_namespaced_tags_stay_components() {
    let src = "<svelte:component this={widget} innerHTML={markup} />\n";
    assert!(SvelteSpec.template_writes(src).is_empty());
}

#[test]
fn lookalike_property_names_are_not_writes() {
    let src = "<div data-innerHTML={x} innerHTMLY={y}></div>\n";
    assert!(SvelteSpec.template_writes(src).is_empty());
}

#[test]
fn raw_html_inside_a_script_is_not_a_write() {
    let src = "<script>\nconst tpl = '{@html x}'\n</script>\n";
    assert!(SvelteSpec.template_writes(src).is_empty());
}

#[test]
fn raw_html_inside_a_comment_is_not_a_write() {
    let src = "<!-- {@html userInput} -->\n<div>{@html real}</div>\n";
    let writes = SvelteSpec.template_writes(src);
    assert_eq!(writes.len(), 1, "only the live write: {writes:?}");
    assert_eq!(&src[writes[0].0..writes[0].1], "real");
}

#[test]
fn object_and_template_literal_expressions_are_whole() {
    let src = "{@html { a: 1 }.a}{@html `${a} ${b}`}";
    let writes = SvelteSpec.template_writes(src);
    assert_eq!(writes.len(), 2, "two writes: {writes:?}");
    assert_eq!(&src[writes[0].0..writes[0].1], "{ a: 1 }.a");
    assert_eq!(&src[writes[1].0..writes[1].1], "`${a} ${b}`");
}

#[test]
fn brace_inside_a_string_does_not_close_the_tag() {
    let src = "{@html '}' + tail}";
    let writes = SvelteSpec.template_writes(src);
    assert_eq!(writes.len(), 1);
    assert_eq!(&src[writes[0].0..writes[0].1], "'}' + tail");
}

#[test]
fn multibyte_markup_keeps_offsets() {
    let src = "<h1>héllo ✨</h1>\n{@html x}\n";
    let writes = SvelteSpec.template_writes(src);
    assert_eq!(writes.len(), 1);
    let out = SvelteSpec.preprocess(src);
    assert_eq!(out.len(), src.len());
    assert!(!out.contains("héllo"));
}

/// Reactive labels and store refs are why a Svelte script needs no
/// rewrite: they must parse as plain TypeScript.
#[test]
fn reactive_script_parses_without_errors() {
    let src = "<script lang=\"ts\">\n  export let count: number\n  $: doubled = count * 2\n  const label = $count\n</script>\n<p>{doubled}</p>\n";
    let blanked = SvelteSpec.preprocess(src);
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&SvelteSpec.tree_sitter_language())
        .expect("TSX grammar available");
    let tree = parser.parse(&*blanked, None).expect("parse");
    assert!(
        !tree.root_node().has_error(),
        "blanked Svelte script must parse: {}",
        tree.root_node().to_sexp()
    );
}

#[test]
fn fact_language_delegates_to_typescript() {
    assert_eq!(SvelteSpec.fact_language(), "typescript");
}

/// `let html` filled by an event handler must be visible to the template.
#[test]
fn a_script_assignment_is_exposed_as_a_template_binding() {
    let src = "<script lang=\"ts\">\n  let html = ''\n  function load() {\n    html = req.query.q\n  }\n</script>\n{@html html}\n";
    let bindings = SvelteSpec.template_bindings(src);
    assert_eq!(bindings.len(), 1, "{bindings:?}");
    assert_eq!(bindings[0].0, "html");
    assert_eq!(&src[bindings[0].1 .0..bindings[0].1 .1], "req.query.q");
}

/// A component with no reassigned module binding adds no binding channel.
#[test]
fn a_declaration_only_script_has_no_bindings() {
    let src = "<script>\nconst msg = 'hi'\n</script>\n<p>{msg}</p>\n";
    assert!(SvelteSpec.template_bindings(src).is_empty());
}
