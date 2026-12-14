---
title: Language crate
description: Use frensense-lang on its own - parse with the right grammar, classify nodes, resolve framework file kinds and read rule cards without the engine.
---

# Use the language crate

`frensense-lang` holds what Frensense knows about each language: which
tree-sitter grammar a file uses, which node is a function, a call or a member
access, how imports are extracted, which packages belong to which sink
category, and the severity and rule vocabulary every producer speaks. It holds
no analysis logic and does not depend on the engine, so your own Rust project
can use that knowledge directly.

The scanner reads these languages: <!-- docs:gen languages -->`angular`, `astro`, `c`, `go`, `javascript`, `python`, `rust`, `svelte`, `typescript`, `vue`<!-- /docs:gen -->. (`--language` filters on exactly this list.)

```bash
cargo add frensense-lang

# Or only the grammars you need:
cargo add frensense-lang --no-default-features --features typescript,python
```

<!-- docs:gen features frensense-lang -->
| Feature | Enables |
| --- | --- |
| `default` | `typescript`, `javascript`, `go`, `python`, `rust-grammar`, `c-grammar` |
| `typescript` | `dep:tree-sitter-typescript` |
| `javascript` | `dep:tree-sitter-javascript` |
| `go` | `dep:tree-sitter-go` |
| `python` | `dep:tree-sitter-python` |
| `rust-grammar` | `dep:tree-sitter-rust` |
| `c-grammar` | `dep:tree-sitter-c` |
<!-- /docs:gen -->

A language is registered only when its feature is on, so `spec_for_ext("go")`
is `None` in a build that left `go` out. Every example below assumes the
default features.

## Parse a file

`parse` applies the spec's grammar and its preprocessing (a Vue component's
markup is blanked so the TypeScript parser sees only the script block, at the
same byte offsets), then returns the tree together with the text its byte
ranges index.

```rust
use frensense_lang::{parse, spec_for_ext, NodeRole};

let spec = spec_for_ext("ts").expect("TypeScript is registered");
let parsed = parse(spec, "const id = req.query.id;\n").expect("the grammar loads");

assert!(!parsed.has_errors());
assert_eq!(parsed.text(), "const id = req.query.id;\n");

let mut calls = 0;
let mut stack = vec![parsed.root_node()];
while let Some(node) = stack.pop() {
    if let NodeRole::Call { .. } = spec.classify(node.kind()) {
        calls += 1;
    }
    let mut cursor = node.walk();
    stack.extend(node.children(&mut cursor));
}
assert_eq!(calls, 0); // a property access, not a call
```

`NodeRole::Call` carries the grammar's field names (`callee_field`,
`args_field`), so one match arm reads JavaScript, Go, Rust and Python calls.
Code that matches on raw node-kind strings has to be written once per grammar.

tree-sitter does not fail on a syntax error: it returns a tree containing
`ERROR` or missing nodes. `has_errors()` is what tells a caller to report the
file as partially analyzed rather than clean.

## Look up a language

`spec_for_ext("py")` and `spec_for_path(path)` answer from the global registry,
which contains every language the enabled Cargo features compile in, and
`all_specs()` iterates them. An extension has no leading dot.

```rust
use std::path::Path;

use frensense_lang::{all_specs, spec_for_ext, spec_for_path};

let by_path = spec_for_path(Path::new("src/app.py")).expect("python is registered");
let by_ext = spec_for_ext("py").expect("python is registered");
assert_eq!(by_path.name(), by_ext.name());
assert!(by_ext.extensions().contains(&"py"));

let mut names: Vec<&str> = all_specs().map(|s| s.name()).collect();
names.sort();
assert!(names.contains(&"python"));
```

Several extensions can share a spec, and one language can have more than one
spec: the JavaScript family has dialect specs for Vue, Svelte, Angular and Astro
components, selected by extension. Treat `name()` as an identifier for the spec,
not as a display string.

## What is this file? Framework models

A language spec answers "how do I read this syntax". A framework model answers
"what am I looking at": the same TypeScript file means different things in
different trees. `framework::resolve_file(path, language)` is the one entry
point. It is data plus a deterministic resolver: the first matching model wins,
so the answer does not depend on directory iteration order. `language` is the
fact language (`typescript`), not the extension.

```rust
use frensense_lang::framework::{is_route_file, resolve_file, FileKind};

let page = resolve_file("src/components/Button.vue", "typescript");
assert_eq!(page.kind, FileKind::Sfc);
assert_eq!(page.framework, Some("vue"));

let plain = resolve_file("src/lib/format.ts", "typescript");
assert_eq!(plain.kind, FileKind::Library);
assert_eq!(plain.framework, None);

assert!(is_route_file("pages/api/hello.ts", "typescript"));
```

`FileKind::is_route()` and `ROUTE_KINDS` are what route detection reads, so a
`.get` or `.post` call in a library file is not mistaken for an HTTP entry
point. Supporting another framework is data: add a `Framework` entry to
`FRAMEWORKS` with its packages and ordered file rules, and no engine code
changes.

## Rule cards, roles and severities

The vocabulary a finding is reported in is public, so a project can share it for
its own findings even when it parses with something else.

```rust
use frensense_lang::rule_card::{all_cards, card_by_id, cwe_url};
use frensense_lang::SinkRole;

let card = all_cards().next().expect("at least one rule card ships");
assert_eq!(card_by_id(card.id).map(|c| c.id), Some(card.id));
assert!(!card.title.is_empty() && !card.fix.is_empty());
for cwe in card.cwe {
    assert!(cwe_url(cwe).starts_with("https://"));
}

let role = SinkRole::from_tag("xss").expect("xss is a sink role");
assert_eq!(role.tag(), "xss");
```

A card has a stable `id` (`taint.<class>` for taint findings, `check.<name>` for
structural checks), a `title`, a `why`, a `fix` and the CWE ids it maps to.
`SinkRole` carries the severity signal (`default_level()`), and `SanitizerKind`
says which class of injection a sanitizer defeats; the engine branches on that
kind, not on a sanitizer's name.

## Register your own language

A language is an implementation of the `LanguageSpec` trait. Nine methods are
required (`name`, `extensions`, `tree_sitter_language`, `classify`,
`wrap_region`, `import_node_kinds`, `extract_imports`, `package_category`,
`classify_param_taint`); the rest have defaults you override where your grammar
differs. Put the spec in a registry you own; the global registry is immutable.

```rust
use std::sync::Arc;

use frensense_lang::providers::python::PythonSpec;
use frensense_lang::LanguageRegistry;

let mut registry = LanguageRegistry::new();
assert!(registry.for_extension("py").is_none());

// Here a built-in spec; yours implements `LanguageSpec` the same way.
registry.register(Arc::new(PythonSpec));
let spec = registry.for_extension("py").expect("just registered");
let parsed = frensense_lang::parse(spec, "x = 1\n").expect("the grammar loads");
assert!(!parsed.has_errors());

// Or start from the feature-gated built-ins and add on top.
let registry = LanguageRegistry::with_default_specs();
assert!(registry.for_extension("py").is_some());
```

The engine takes its specs from the global registry, so a spec you put in your
own registry is yours to parse and classify with; the scanner does not pick it up
on its own.

## Where things are

The generated map below is built from the crate's public API snapshot and the
first line of each module's `//!` documentation, so it cannot go stale.

<!-- docs:gen api-map frensense-lang -->
| Module | What is public | Summary |
| --- | --- | --- |
| `framework` | 3 structs, 2 enums, 3 fns, 1 const | Declarative framework models: which file is what, and which packages make a file that framework's. |
| `intrinsics` | 1 fn | Method names the languages' own builtin types carry. |
| `providers` | 5 mods, 10 structs, 1 enum, 1 trait | Built-in [`LanguageSpec`](crate::spec::LanguageSpec) providers. |
| `registry` | 1 struct, 3 fns | A thread-safe registry that maps file extensions and language names to [`LanguageSpec`] implementations. |
| `rule_card` | 1 struct, 10 fns | Rule cards: the one place a finding's identity, title, CWE and advice live. |
| `rules` | 13 consts | Stable rule identifiers emitted by engine checkers. |
| `severity` | 2 structs, 6 enums, 10 fns, 1 const | Severity declarations, the tier ladder, and advisory registries. |
| `spec` | 3 structs, 8 enums, 1 trait, 3 fns, 1 type | The [`LanguageSpec`] trait is the single contract every language must satisfy. |
<!-- /docs:gen -->

## Stability

Semantic versioning with the Cargo `0.x` rule. The public API is snapshotted in
[`api/frensense-lang.txt`](https://github.com/Friehub/Frensense-v2/blob/main/api/frensense-lang.txt)
and CI fails when code and snapshot disagree. Enums that grow (`NodeRole`,
`FileKind`, `SinkRole`) are `#[non_exhaustive]`: match with a wildcard arm. The
generated reference for every item is at
[`/rustdoc/frensense_lang/`](/rustdoc/frensense_lang/).

<!-- docs:strict -->
<!-- docs:covers frensense_lang::parse frensense_lang::registry frensense_lang::framework frensense_lang::rule_card frensense_lang::severity::SinkRole frensense_lang::spec::LanguageSpec -->
<!-- docs:external LanguageSpec, NodeRole, SinkRole, SanitizerKind, FileKind, Framework, ROUTE_KINDS, FRAMEWORKS -->
