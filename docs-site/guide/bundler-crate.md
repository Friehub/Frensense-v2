---
title: Bundler crate
description: Build, load, verify and apply .frc fact bundles from Rust - the knowledge the Frensense engine scans with.
---

# Use the bundler crate

The engine does not hard-code which calls are dangerous. That knowledge is data
in a `.frc` bundle: sinks, sources, sanitizers and policy facts, each with the
evidence that produced it. `frensense-bundler` is the crate that builds those
bundles from a corpus of vulnerable/safe code pairs, reads them back, and checks
them. Use it to load a bundle into your own embedding of the engine, to build
bundles in a pipeline, or to gate a corpus in CI.

```bash
cargo add frensense-bundler
```

<!-- docs:gen features frensense-bundler -->This crate defines no Cargo features.<!-- /docs:gen -->

The same code backs the `frensense bundle` commands. Authoring a corpus is
covered in [Corpus authoring](/corpus/authoring); this page is about the Rust
API.

## What a bundle is

A bundle is a small header followed by a payload. The header says what the file
is and what may read it: the format `version`, the `trust` tier, the
`requires_engine` range, a `checksum` and a `vocabulary` fingerprint. The payload
is the facts (`learned_facts`) and the scopes that narrow them (which package
or receiver a sanitizer applies to, which class it defeats), plus the policy
pack and per-rule metadata.

The default knowledge ships inside the binary, and you can read it without any
file:

```rust
use frensense_bundler::format::{check_engine_compatibility, default_pack, BUNDLE_VERSION};

let pack = default_pack();
assert_eq!(pack.header.version, BUNDLE_VERSION);
assert!(!pack.learned_facts.is_empty());

// A bundle declares the engines it works with; a mismatch is an error you can show.
assert!(check_engine_compatibility(&pack.header).is_ok());
```

`load_bundle(bytes)` parses any bundle and rejects a wrong magic number, an
unsupported version and a failed checksum with an explanatory `Err(String)`.
`read_bundle_parts` returns only the header and the raw payload when you want
to inspect a file without decoding it.

### Trust tiers decide what a bundle may do

`BundleTrust` has three tiers. A `Certified` bundle may ship everything. A
`Community` bundle may ship a sanitizer only when it is scoped both to a class
and to a package or receiver. A `Custom` bundle is additive only: sinks, sources
and policies, never sanitizers, because a sanitizer is the one fact that
silences findings.

Always read facts through `LoadedBundle::effective_learned_facts()`. It applies
the tier filter once, for every consumer. Reading the `learned_facts` field
directly bypasses that filter and lets an untrusted bundle suppress findings.
`withheld_sanitizers()` counts what the tier removed, and
`withheld_sanitizers_notice()` is the text to show the user.

## Give a scan the bundle's knowledge

`tables_from_exts_with_pack` builds the `TaintConfig` and `FactTable` for the
languages you are about to scan from a set of entries. It is the same assembly
order the scanner uses, so what you get cannot drift from the binary:

```rust
use frensense_bundler::format::default_pack;
use frensense_engine::analysis::taint::engine::BackwardVerdict;
use frensense_engine::analysis::taint::facts::tables_from_exts_with_pack;
use frensense_engine::scan::scan;

let entries = default_pack().effective_learned_facts();
let (config, facts) = tables_from_exts_with_pack(["ts"], &entries);

let files = vec![(
    "app.ts".to_string(),
    "import express from 'express'\nconst app = express()\napp.get('/x', (req, res) => {\n  eval(req.query.code)\n})\n".to_string(),
    "ts".to_string(),
)];
let result = scan(&files, &config, &facts);
assert!(result
    .located
    .iter()
    .any(|l| l.finding.verdict == BackwardVerdict::Vulnerable));
```

To layer your own bundle on the shipped knowledge, load it, take its
`effective_learned_facts()`, and merge a table built from them with
`fact_table_from_entries` into the table above. Facts from a later layer win
over the earlier ones. Bundle scopes (the package a sanitizer is limited to, the
class it defeats) are part of the payload and are applied by the binary in
addition to the entries; if you rely on scoped sanitizers, apply
`effective_sanitizer_scopes()` as well.

## Build a bundle from a corpus

A corpus is a directory of pairs: `<name>_positive.<ext>` is code with a real
flaw and `<name>_negative.<ext>` is the safe version of the same code. An
optional `// [frensense]` header names the bug class or CWE, and an optional
`bug_classes.json` is the registry those names are checked against: a typo in a
class fails the build rather than shipping facts nothing can classify.

`build_facts_bundle` replays every pair through the engine. A fact is published
only if the engine finds the flaw in the positive file with the fact and stops
finding it in the negative one. It returns the bundle bytes and a summary of the
published facts for reporting (the bundle itself holds the entries the engine
reads, which can be more than the summary lists):

```rust
use frensense_bundler::builder::build_facts_bundle;
use frensense_bundler::format::{load_bundle, BUNDLE_VERSION};

let dir = tempfile::tempdir().expect("temp dir");
std::fs::write(
    dir.path().join("q_positive.js"),
    "// [frensense]\n// cwe: CWE-89\nfunction h(req, db) {\n  const q = 'SELECT 1 WHERE a=' + req.query.a;\n  return db.runQuery(q);\n}\n",
)
.expect("write positive");
std::fs::write(
    dir.path().join("q_negative.js"),
    "function h(req, db) {\n  return db.runQuery('SELECT 1 WHERE a=?', [req.query.a]);\n}\n",
)
.expect("write negative");

let (bytes, published) = build_facts_bundle(dir.path()).expect("the corpus builds");
let loaded = load_bundle(&bytes).expect("the bytes we just wrote load");
assert_eq!(loaded.header.version, BUNDLE_VERSION);
assert!(!published.is_empty(), "the pair teaches at least one fact");
assert!(!loaded.learned_facts.is_empty());
```

`run_facts_pipeline(corpus_dir, out_path)` does the same and writes the `.frc`
file. The `_with_trust` variants build a bundle at a chosen `BundleTrust`; the
default tier is the most restrictive that fits, so a build never claims more
trust than it was asked for.

Two properties are worth designing around. Publishing is capped (a few facts per
cell and per class and language), so a very large corpus does not mean a
proportionally large bundle. And build time grows faster than linearly in the
number of pairs that vote for the same family, which is why large corpora are
split into per-language or per-framework bundles.

## Check a corpus and a bundle

Two checks keep a corpus honest, and both are usable from code and from the CLI:

- `lint::cli` and `lint::Report` check the corpus itself: unknown header keys,
  undeclared classes, pairs where the negative does not differ from the positive.
  `Report::errors()` and `Report::warnings()` give the counts a CI gate needs, and
  `coverage_table` renders which classes and languages the corpus covers.
- `verify::verify(corpus, bundle, &Options)` replays a corpus against a built
  bundle and returns a `Report`. `Report::ok()` is the gate and `failures()`
  says which cases regressed. Run it against a held-out corpus the bundle was not
  built from; a bundle that verifies only against its own source proves it
  memorized, not that it generalizes.

`mine` is the discovery side: `mine::mine(leads)` takes candidate findings
(`parse_leads` reads them, `leads_from_bundle` derives them from a bundle) and
sorts them into accepted, provisional and rejected, and
`accepted_facts_txt` renders the accepted ones as `facts.txt` lines you review
and commit. It proposes; a person decides.

## Where things are

The generated map below is built from the crate's public API snapshot and the
first line of each module's `//!` documentation, so it cannot go stale.

<!-- docs:gen api-map frensense-bundler -->
| Module | What is public | Summary |
| --- | --- | --- |
| `builder` | 2 fns | Bundle construction: corpus pairs → replay-verified facts → `.frc` bytes. |
| `extract` | 7 mods, 11 structs, 4 enums, 41 fns | Fact extraction from positive/negative corpus pairs (§9). |
| `fact_extract` | 7 mods, 11 structs, 4 enums, 41 fns | Backwards-compatible facade for fact extraction. |
| `format` | 16 structs, 1 enum, 11 fns, 1 type, 3 consts | The `.frc` bundle: format envelope + payload types. |
| `lint` | 6 structs, 1 enum, 5 fns, 2 consts | Corpus lint: refuses families that would teach the engine the wrong thing. |
| `mine` | 3 structs, 2 enums, 5 fns | Mined candidates: library calls and fix-commit twins turned into corpus pairs a machine writes, and then into facts only when the replay gate accepts them. |
| `pipeline` | 2 fns | Corpus directory in, `.frc` file out: build the bundle, write it, and report what it teaches. |
| `verify` | 4 structs, 1 enum, 2 fns | Post-build verification: `frensense bundle verify <corpus> <out.frc>`. |
<!-- /docs:gen -->

## Stability

Semantic versioning with the Cargo `0.x` rule. The bundle format has its own
version (`BUNDLE_VERSION`), and `MIN_SUPPORTED_VERSION` is the oldest a reader
still accepts, so a new engine keeps reading older bundles for a stated window.
The public API is snapshotted in
[`api/frensense-bundler.txt`](https://github.com/Friehub/Frensense-v2/blob/main/api/frensense-bundler.txt)
and CI fails when code and snapshot disagree. The generated reference for every
item is at [`/rustdoc/frensense_bundler/`](/rustdoc/frensense_bundler/).

<!-- docs:strict -->
<!-- docs:covers frensense_bundler::format frensense_bundler::builder frensense_bundler::pipeline frensense_bundler::verify frensense_bundler::lint::Report frensense_bundler::mine -->
<!-- docs:external TaintConfig, FactTable, BundleTrust, LoadedBundle, BundleHeader, Certified, Community, Custom, Report, Options, BUNDLE_VERSION, MIN_SUPPORTED_VERSION, ENGINE_CLASS_IDS -->
