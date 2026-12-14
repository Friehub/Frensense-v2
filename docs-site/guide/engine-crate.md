---
title: Engine crate
description: Embed the Frensense analysis engine in your own Rust program - scan source, read verdicts, and tell a clean result from an incomplete one.
---

# Use the engine crate

`frensense-engine` is the analysis core behind the `frensense` binary. It lowers
source files to a typed IR, builds the value-flow and call graphs, and runs the
interprocedural taint walk and the structural checks. It is a library: it does
not walk directories, read bundles or print reports. Those belong to the
binary. Use the crate when you want findings as Rust values inside your own
tool: an editor integration, a CI gate with custom policy, a review bot, a test
harness.

```bash
cargo add frensense-engine
```

<!-- docs:gen features frensense-engine -->
| Feature | Enables |
| --- | --- |
| `default` | `rust`, `typescript`, `full-analysis` |
| `rust` | `dep:tree-sitter-rust` |
| `typescript` | `dep:tree-sitter-typescript`, `dep:tree-sitter-javascript` |
| `python` | `dep:tree-sitter-python` |
| `html` | nothing else |
| `serialize` | `dep:serde` |
| `full-analysis` | nothing else |
<!-- /docs:gen -->

The language front ends (which grammar parses a `.ts` file, which node is a
call) live in [`frensense-lang`](/guide/library); the engine depends on it. The
knowledge about which calls are sinks, sources and sanitizers is data: you pass
it in, or load it from a [`.frc` bundle](/guide/bundler-crate).

## Scan some files

A scan takes three things: the files, a `TaintConfig` naming your sources,
sinks and sanitizers, and a `FactTable` the calls resolve against. Each file is
a `(path, source, extension)` triple of `String`s; the extension has no dot and
picks the language (`ts`, `py`, `go`, ...).

```rust
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::engine::BackwardVerdict;
use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::scan::scan;

let config = TaintConfig {
    sources: ["req.body".to_string()].into_iter().collect(),
    sinks: ["query".to_string()].into_iter().collect(),
    sanitizers: ["escape".to_string()].into_iter().collect(),
};
let facts = FactTable::from_config(&config);

let files = vec![
    (
        "lib.ts".to_string(),
        "declare const db: any\nexport function run(q: string) { db.query('SELECT ' + q) }\n".to_string(),
        "ts".to_string(),
    ),
    (
        "app.ts".to_string(),
        "import { run } from './lib'\nexport function h(req: any) { run(req.body.id) }\n".to_string(),
        "ts".to_string(),
    ),
];

let result = scan(&files, &config, &facts);

// The source is in app.ts and the sink in lib.ts; the finding sits at the sink.
let hit = result
    .located
    .iter()
    .find(|l| l.finding.verdict == BackwardVerdict::Vulnerable)
    .expect("cross-file flow is found");
assert_eq!(hit.file, "lib.ts");
assert_eq!(hit.finding.function, "run");
assert_eq!(hit.line, 2);
```

`scan` lowers every file once and analyzes them as one program, which is why a
flow can cross files. `scan_file` analyzes a single buffer and can only find
flows whose source and sink are both inside it; that is the right call for an
editor that has one open document.

## Read the result

`ScanResult` has the findings in two shapes. `findings` is the bare list;
`located` is the same list with the file, line and column of the sink, and is
what a reporter uses. Take `located`.

Each `SinkFinding` carries a `verdict`:

| Verdict | Meaning | Treat it as |
| --- | --- | --- |
| `Vulnerable` | A configured source reaches this sink argument. | an alert |
| `Sanitized` | Every backward path is cut by a sanitizer. | safe |
| `Unknown` | The walk reached a definition it cannot resolve inside the analysed program (an unlinked parameter of an external callee, a global with no local definition). | needs review or a wider config |
| `Clean` | No definition feeds the argument: a literal or constant. | safe |

Only `Vulnerable` is an alert. Reporting `Unknown` as a finding turns an honest
"I cannot tell" into noise, and dropping it silently hides the cases the
analysis could not decide; surface it separately if you surface it at all.

The rest of a finding explains itself: `sink` and `function` name the call and
the function containing it, `arg_slot` the dangerous argument, `source_desc`
the source that reached it, `role` the kind of sink, and `path` the steps the
value took, so a verdict can be audited rather than trusted. When a walk ends
without a verdict, `cut_reasons` says why it stopped (for example
`"unresolvable"`), and `cut_sites` names the concrete places: a call with no
analysed callee (its `detail` is the callee), a parameter no call site feeds, a
global, a pointer dereference, an indirect call. For an `Unknown` verdict that
is the actionable answer to "what would make this decidable": teach the engine
the callee as a source, sink or sanitizer. `suppressions` lists the bundle
sanitizer facts that silenced an argument.

Structural checks (memory lifecycle, guard bypass, schema policy, weak crypto)
do not follow taint. Their results are in `checker` and `located_checker`, each
a `CheckerFinding` with a `rule`, a `message` and a `severity` string.

```rust
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::engine::BackwardVerdict;
use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::scan::scan_file;

let config = TaintConfig {
    sources: ["req.body".to_string()].into_iter().collect(),
    sinks: ["query".to_string()].into_iter().collect(),
    sanitizers: Default::default(),
};
let facts = FactTable::from_config(&config);
let source = "declare const db: any\nexport function h(req: any) {\n  db.query(req.body.id)\n}\n";

let result = scan_file("a.ts", source, "ts", &config, &facts);
for l in &result.located {
    if l.finding.verdict == BackwardVerdict::Vulnerable {
        println!("{}:{}:{} {} reaches {}", l.file, l.line, l.column, l.finding.source_desc.as_deref().unwrap_or("a source"), l.finding.sink);
    }
}
assert_eq!(result.located.iter().filter(|l| l.finding.verdict == BackwardVerdict::Vulnerable).count(), 1);
```

## A quiet result is not a clean result

The analysis is bounded so that it always terminates. A bound that truncates
analysis is recorded, not hidden, and files the engine could not read are
counted. Before you tell a user "no findings", look at the telemetry:

```rust
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::scan::scan_file;

let config = TaintConfig::default();
let facts = FactTable::from_config(&config);

// A file whose extension no language registers is counted as failed, not skipped silently.
let result = scan_file("notes.zzz", "anything", "zzz", &config, &facts);
assert_eq!(result.telemetry.input.failed, 1);
assert!(!result.telemetry.is_complete());

// A file with a syntax error is analysed from the recovered tree and flagged partial.
let result = scan_file("a.ts", "export function f( { return 1 ", "ts", &config, &facts);
assert_eq!(result.telemetry.input.parse_partial, 1);
assert!(!result.telemetry.is_complete());
```

`telemetry.is_complete()` is `true` only when no safety valve fired
(`telemetry.caps`: each `CapHit` names the bound, how often it fired and what
it does to the result), no file failed to read, parse or lower, no file
parsed only partially, and no error was recorded. (`input.unsupported` is for a
frontend that discovers input: the engine's `scan` leaves it at 0.) `analysis_incomplete` on the result lists
functions whose analysis was cut short. A CI gate should fail, or at least warn,
on an incomplete scan; a dashboard should show the caps next to the count.

Telemetry also has per-phase timings and the slowest files and functions. Those
are the only part of a result that varies between runs; findings are
deterministic (see below).

## Lower once, scan many times

`scan` lowers on every call. When you scan the same program under different
configurations, lower it once with `prepare` and call `scan_prepared`:

```rust
use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::engine::BackwardVerdict;
use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::scan::{prepare, scan_prepared};

let files = vec![(
    "a.ts".to_string(),
    "declare const db: any\nexport function h(req: any) {\n  db.query(req.body.id)\n}\n".to_string(),
    "ts".to_string(),
)];
let program = prepare(&files).expect("lowering failures are recorded, not returned");

let strict = TaintConfig {
    sources: ["req.body".to_string()].into_iter().collect(),
    sinks: ["query".to_string()].into_iter().collect(),
    sanitizers: Default::default(),
};
let lax = TaintConfig::default();

let with_sink = scan_prepared(&program, &strict, &FactTable::from_config(&strict));
let without = scan_prepared(&program, &lax, &FactTable::from_config(&lax));
assert!(with_sink.located.iter().any(|l| l.finding.verdict == BackwardVerdict::Vulnerable));
assert!(without.located.iter().all(|l| l.finding.verdict != BackwardVerdict::Vulnerable));
```

`ProgramBuilder` is the incremental form of `prepare`: `add_file` lowers one
file and returns a `FileReport` (functions found, whether the parse was
partial, an error if lowering failed, the time taken), which is what a progress
bar or a read-error report needs. `finish` yields the `PreparedProgram`.

```rust
use frensense_engine::scan::ProgramBuilder;

let source = "export function f(a: number) { return a + 1 }\n";
let mut builder = ProgramBuilder::new();
let report = builder.add_file("a.ts", source, "ts", None);
assert!(report.error.is_none());
assert_eq!(report.functions, 1);
let program = builder.finish();
assert_eq!(program.files(), vec!["a.ts"]);
```

## Run scans on a big stack

The IR lowering and the walks recurse over syntax trees and call chains. The
`frensense` binary runs each scan on a thread with a 32 MiB stack. A library
caller on a default 2 MiB spawned thread, or the main thread (typically 8 MiB), has less
headroom, so give the scan its own thread:

```rust
use std::thread;

use frensense_engine::analysis::taint::config::TaintConfig;
use frensense_engine::analysis::taint::facts::FactTable;
use frensense_engine::scan::scan_file;

let handle = thread::Builder::new()
    .name("frensense-scan".into())
    .stack_size(32 * 1024 * 1024)
    .spawn(|| {
        let config = TaintConfig::default();
        let facts = FactTable::from_config(&config);
        scan_file("a.ts", "export const x = 1\n", "ts", &config, &facts).telemetry.is_complete()
    })
    .expect("spawn scan thread");
assert!(handle.join().expect("scan thread did not panic"));
```

Pathologically deep input (hundreds of thousands of nested expressions) can
still exhaust a stack; bound the size of what you feed the engine, and treat a
file above your limit as failed rather than as clean.

## Determinism

The same files, config and facts produce the same findings in the same order,
at any thread count. The crate enforces this by construction: no wall-clock,
environment or hash-order input reaches a finding, and parallel work is
merged and sorted before output. If you build on top, keep it that way: sort
what you collect from your own threads, and keep timings out of anything you
compare or cache. Telemetry timings are the exception and are not stable.

## Where things are

The generated map below is built from the crate's public API snapshot and the
first line of each module's `//!` documentation, so it cannot go stale.

<!-- docs:gen api-map frensense-engine -->
| Module | What is public | Summary |
| --- | --- | --- |
| `analysis` | 8 mods, 27 structs, 13 enums, 11 fns, 3 consts | Analysis engines: the consumers of the IR and program graph. |
| `checks` | 2 mods, 3 structs, 2 enums, 2 fns | Non-dataflow checks: policy assertions over the lowered IR that need no taint analysis. |
| `debug_flags` | 1 struct, 1 fn | Debug-tracing flags, installed once per process by the binary. |
| `graph` | 1 mod, 3 structs, 1 enum, 1 const | Program-graph construction: def-use made explicit and interprocedural. |
| `harness` | 2 fns | Shared analysis harness: the ONE implementation of "source text → lowered, SSA'd, interprocedurally-linked program graph" used by the scanner, the e2e drivers, and the bundler's fact extractor. |
| `ir` | 4 mods, 9 structs, 4 enums, 2 consts | The IR layer: pure data and the compiler frontend. |
| `scan` | 8 structs, 5 fns | The stable scan API (`8.10`): source text + facts → findings. |
| `telemetry` | 11 structs, 1 enum, 2 consts | Everything a scan measured and used to throw away. |
<!-- /docs:gen -->

Teaching the engine new sinks, sources and sanitizers is done with facts, not
code. See [Teach Frensense](/guide/teachability) for the model and
[the bundler crate](/guide/bundler-crate) for compiling and loading them.

## Stability

The crate follows semantic versioning with the Cargo `0.x` rule (a minor bump
may break). The public API is snapshotted in
[`api/frensense-engine.txt`](https://github.com/Friehub/Frensense-v2/blob/main/api/frensense-engine.txt)
and CI fails when the code and the snapshot disagree. Result types that may
grow carry `#[non_exhaustive]`; match with a wildcard arm, and construct them
through their builders where one exists. Each release is recorded in the crate's
changelog, and the generated reference for every item is at
[`/rustdoc/frensense_engine/`](/rustdoc/frensense_engine/).

<!-- docs:strict -->
<!-- docs:covers frensense_engine::scan frensense_engine::telemetry frensense_engine::analysis::taint::config frensense_engine::analysis::taint::engine::SinkFinding frensense_engine::analysis::taint::engine::BackwardVerdict frensense_engine::analysis::taint::facts::FactTable -->
