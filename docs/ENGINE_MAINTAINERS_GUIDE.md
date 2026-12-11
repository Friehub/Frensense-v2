<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2024-2026 Friehub. All rights reserved. -->

# Frensense Engine Maintainers' Guide

This guide is for contributors changing `frensense-engine`. The repository
root [`AGENTS.md`](../AGENTS.md) remains the source of truth for architecture,
knowledge lanes, purity constraints, changelog policy, and required CI. The
crate-level [`frensense-engine/AGENTS.md`](../frensense-engine/AGENTS.md)
contains the short working contract agents should apply before editing this
crate.

This is a design and migration guide, not a directive to refactor every large
file immediately. Prefer small behavior-preserving moves with focused tests.

## 1. The basic rule: split by responsibility, not line count alone

The Rust language and official style guide do not prescribe a maximum source
file length. A 500-line threshold can still be useful as a **local review
trigger**: above it, ask whether multiple responsibilities, algorithms, or
public concepts have become hard to navigate. Do not split code into arbitrary
fragments solely to get under 500 lines; a good extraction should make
ownership, invariants, or privacy clearer.

A useful module generally has:

- one named responsibility or closely related set of operations;
- a small interface to its parent/siblings;
- private implementation details by default;
- tests that exercise that responsibility;
- comments/docs that describe its contract, not just the code's history.

Prefer a parent module as a facade/orchestrator and private child modules for
implementation. Keep old public paths through intentional re-exports where
compatibility requires them. Rust privacy lets the implementation move while
the API stays deliberate.

## 2. Current hotspots and proposed seams

These are suggested boundaries based on the current code layout, not a
prescription to perform all splits in one change. `N lines` refers to the
current checkout observed during this audit and will change over time.

| Current file | Why it is a hotspot | Candidate responsibility split |
|---|---|---|
| `src/analysis/taint/engine/walk.rs` (~1,359) | One `impl BackwardTaintEngine` contains package-origin resolution, sink-root exploration, traversal, and supporting constant/branch feasibility logic. | Keep one private `walk` module for traversal state and orchestration; extract constant folding/phi feasibility into `feasibility.rs`; extract package/import-origin resolution into `origin.rs` if it can use a narrow input/context. Keep the engine's shared private state in `engine/mod.rs` or a private `state.rs`; avoid moving methods merely to cut lines if it creates broad `pub(crate)` fields. |
| `src/graph/svfg.rs` (~1,133) | Node/graph data model, serde representation, graph building, heap/buffer edges, and IR instruction-use/def utilities share one file. | `node.rs` for `NodeKey`/`NodeKind`/`SvfgNode`; `builder.rs` for `SvfgBuilder` and graph construction; optionally `edges.rs` for heap/buffer edge construction. Let `svfg.rs` remain the narrow graph facade. Preserve deterministic serialization and existing public paths with re-exports if needed. |
| `src/ir/lowering/control_flow.rs` (~944) | `LoweringContext` handles loops, switch, ternary/if, preprocessor branches, labels/goto, return/break/continue, and match. | Split by control construct families with private child modules (e.g. `loops.rs`, `branches.rs`, `match_expr.rs`, `jumps.rs`) only if each family is cohesive. Since Rust inherent `impl` blocks can live in sibling modules, keep methods private to the crate or `pub(super)` as the parent architecture requires. The parent lowering module should own shared context/types. |
| `src/analysis/taint/facts/entries.rs` (~935) | A persisted tagged union has many variants plus identity indexing and table application. | Keep `LearnedFactEntry` and the serialized enum definition in a focused `entries.rs`; move `wire_index`, finding identity extraction, and `apply_with` groups into private implementation modules if they have clear internal helpers. Do not change enum representation, discriminant/wire index mapping, serde defaults, merge precedence, or `.frc` compatibility during a mechanical split. |
| `src/analysis/taint/facts/table.rs` (~832) | The table has many distinct vocabulary families, merge precedence, and convenience matchers. | Keep the `FactTable` type in the facade; move construction/merge logic to `merge.rs`, query methods to private `lookup.rs`, and field groups into nested data only as a deliberate API/data migration. Do not make those implementation modules public just because the public table currently has many fields. |
| `src/analysis/forward/predicates.rs` (~999) | Source matching, sanitizer evaluation, sink classification, member paths, and auth/IDOR suppression are mixed. | `sources.rs`, `sanitizers.rs`, `sinks.rs`, and `receiver_paths.rs` are plausible private modules. Keep shared normalization and path helpers owned by one module and expose only `pub(crate)` functions required by other analysis components. |
| `src/checks/leak.rs` (~894) | One checker combines CFG/reaching-state setup, alias/points-to helpers, transfer functions, guards, and final finding production. | Extract private `dataflow.rs` (state + transfer/fixpoint), `aliases.rs` (union/find and alias normalization), and `report.rs` only if the finding/report boundary is separable. Keep one simple `check` entry point registered in `checks/registry.rs`. |
| `src/checks/policy.rs` (~716) | Requirement evaluation, package scope, trigger discovery, guard dominance, literal extraction, and span reporting are interleaved. | `scope.rs`, `requirements.rs`, `guards.rs`, and `locations.rs` are possible seams. Keep policy conclusions sourced from facts, with the mechanism still in checks. |
| `src/analysis/value.rs` (~614) | The abstract value lattice, transfer functions, branch sharpening, CFG fixpoint, and result query API are together. | Preserve `Value` and `ValueInfo` as the concept/API facade; consider `lattice.rs`, `transfer.rs`, `branches.rs`, and `worklist.rs`. Keep the soundness and convergence contract documented in the parent module. |
| `src/scan.rs` (~676) | Public scan DTOs, isolated file lowering, preparation, scan orchestration, result location mapping, and tests are combined. | Keep `scan.rs` as public facade with `scan`, `prepare`, `scan_prepared`, and result types; use private `prepare.rs`, `run.rs`, `locations.rs`, and `result.rs` as seams. Preserve telemetry draining and scan-call lifecycle carefully; add integration tests at the facade. |

### Recommended extraction sequence

1. Choose one hotspot and write down its current contract and callers.
2. Identify a coherent responsibility whose dependencies can remain private.
3. Move the code mechanically, including attributes, cfgs, docs, and relevant
   tests; do not also change analysis semantics or public API.
4. Use `mod child;` in the parent and `pub(super)`/`pub(crate)` only for
   necessary sibling interaction. Keep external consumers on the established
   facade/re-export paths.
5. Run formatting, the narrow package test, doc build, and a relevant behavior
   fixture; then inspect `git diff` for accidental visibility/API changes.
6. Record a user-visible change in `frensense-engine/CHANGELOG.md` when behavior
   or public contract changed, and take the version decision its SemVer result
   implies (`AGENTS.md` §7.1–§7.2). The root changelog takes only what a
   `frensense` binary user observes; this crate versions independently.

Splitting private modules does not require each module to be under 500 lines.
The goal is easier review and ownership, not a numeric score.

## 3. Public API audit and stabilization

### Current observation

`lib.rs` publicly exposes entire `analysis`, `checks`, `graph`, `ir`,
`harness`, and `telemetry` module trees. Several submodules are also declared
`pub`, and the facts and forward modules use wildcard public re-exports. This
makes implementation paths available to downstream crates by default.

The workspace itself uses deep paths in `frensense`, `frensense-bundler`,
`frensense-packgen`, and `frensense-devtools`. That means an API cleanup must
first migrate these consumers; changing `pub` to private now could break the
workspace and published consumers. Current API exposure is not evidence that
every exposed item was intentionally designed as stable.

Examples of especially high-coupling types:

- `FactTable` exposes dozens of mutable fields, including maps and sets used by
  engine internals and by packgen/bundler. Adding a field, changing its type,
  or making fields private can affect consumers and `.frc` conversion code.
- `FunctionIR`, `BasicBlock`, `Instruction`, and graph structs expose
  representation details. Downstream code can construct or mutate invalid
  shapes unless invariants are enforced at constructors/validation boundaries.
- `PreparedProgram` exposes import/alias data and accounting fields while
  retaining other internals privately; its actual public use should be
  inventoried before moving fields behind getters.
- `scan::ScanResult` and telemetry structs are report-facing DTOs. Their
  field names, optionality, ordering, and serialization are observable.
- `CheckContext` has public fields and `ir()` panics if used with the wrong
  scope. `NonDataflowCheck` is an extension point; document how panics are
  isolated and surfaced in telemetry.

### Staged improvement (avoid an accidental breaking release)

1. **Inventory:** produce an API list for each supported feature set, then
   search all workspace consumers and examples. Mark items as intended
   consumer API, tool/integration extension point, or implementation detail.
2. **Document:** publish the current compatibility policy, MSRV, feature
   guarantees, serialization contract, and supported entry points. Mark
   experimental APIs honestly rather than calling a whole module stable.
3. **Freeze accidental growth:** new implementation helpers default to
   private visibility. Require a public-API rationale in review.
4. **Add facade paths:** expose only intentional names from a small root or
   `api` module. Keep legacy paths as explicit re-exports during a
   deprecation period if external compatibility matters.
5. **Migrate workspace consumers:** make CLI/bundler/packgen/devtools use the
   facade where possible. Some low-level IR/fact construction may need an
   explicit extension API; do not force every consumer into the high-level
   `scan` API if it genuinely needs lower-level analysis.
6. **Narrow only with a version plan:** private fields/newtypes and reduced
   visibility can be breaking. In the current `0.x` series, follow the
   project's declared Cargo SemVer policy, use a breaking release when needed,
   and provide migration notes. Do not slap `#[non_exhaustive]` onto existing
   published types without considering that the attribute also restricts
   downstream construction/matching.
7. **Automate review:** use public API / semver diff tools before releases and
   review feature-specific API surfaces. A diff tool reports changes; people
   still decide whether they are intentional and compatible.

## 4. Library contracts worth documenting

Prioritize rustdoc on public items and tests for behavior that consumers can
observe:

- **Scan inputs:** file tuple meaning `(path, source, extension)`, supported
  extension/spec resolution, duplicate paths/function names, deterministic
  collision naming, parse-partial versus failed-lowering semantics.
- **Errors and completeness:** distinguish returned `Err` from per-file
  failures accounted for in the result; define when a result is incomplete,
  what `Unknown` means, and how safety caps affect precision/coverage.
- **Ordering:** state which vectors/maps are sorted or stable and which are
  unspecified. Never let a randomized-map order become an undocumented
  promise.
- **Resource behavior:** document per-file worker-thread stack use, panic
  containment, bounded work, and repeated-scan lifecycle where relevant.
- **Analysis semantics:** explain the soundness direction and limitations of
  conservative fallback, field points-to, context collapse, and sanitizer
  handling. Do not say “sound” without defining the supported model and
  assumptions.
- **Feature and serialization contract:** identify which public items require
  `serialize`; state whether serialized IR/graph/facts are stable across
  versions, feature sets, and compiler versions. Document wire-index and
  vocabulary fingerprint obligations for `.frc` data.
- **Panic contract:** document programmer-error panics (e.g. wrong check
  context scope) and which extension panics are caught, converted into
  `CheckOutcome`, and still count as an incomplete scan.
- **Trait extension semantics:** `NonDataflowCheck` ordering/scope, whether
  calls may run concurrently, id stability, dedup ownership, diagnostic sink
  behavior, and panic isolation.

For public functions, use rustdoc `# Errors`, `# Panics`, and `# Examples`
sections as applicable. `Result<_, String>` is a weak public error contract;
prefer a typed error when callers need to branch on failure, but do not make a
large error-type migration incidental to a module split.

## 5. Rust tooling: keep a useful stable baseline

The project has a `rust-version = "1.95"`, stable toolchain CI, formatting,
Clippy with warnings denied, workspace tests, an MSRV check, and `cargo-deny`.
The canonical local gate is `scripts/local-ci.sh`; it also runs engine rustdoc,
unused-dependency, isolated-feature, and public API compatibility checks.
Avoid redundant gates and do not assume `.cargo/config.toml` aliases are the CI
source of truth.

### Keep / strengthen the existing baseline

- `cargo fmt --all -- --check`: stable formatter, consistent with current CI.
- `cargo clippy --all-features --all-targets -- -D warnings`: already in the
  canonical gate. Keep lint suppressions local and justified; do not add
  blanket `pedantic` or broad allowances just to silence noisy findings.
- `cargo test --workspace --all-features`: required project regression gate.
  Keep focused engine tests/doc tests and run them during iteration.
- `cargo check --all-features` on the declared MSRV: CI already does this.
  Consider a feature-aware check matrix; `--all-features` can mask optional
  feature-isolation errors.
- `RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links" cargo doc -p frensense-engine --all-features --no-deps`: CI blocks broken public links and links that expose private implementation details.
- `cargo deny check`: runs in CI and local CI; keep advisory/license/source policies current. Do not also run a duplicate RustSec check unless it adds distinct signal.
- `cargo-semver-checks`: CI and local CI compare `frensense-engine` to its latest published release. Review its failures as real compatibility debt; do not silently baseline the current API against itself.
- `cargo-machete`: CI checks workspace libraries; use narrow metadata-backed ignores only for verified generated, macro, or feature-routing references. Remove genuinely unused dependencies instead of ignoring them.
- `cargo-hack check -p frensense-engine --each-feature --locked`: checks no features, all features, and each feature independently. Add explicit combinations only where a dependency relationship requires them; avoid the exponential full powerset by default.

### Adopt selectively

| Tool/practice | Recommendation | Notes |
|---|---|---|
| `cargo-hack` | Required isolated engine feature gate | `--each-feature` plus all/no-default configurations catches common feature isolation mistakes without the full exponential powerset. |
| `cargo-semver-checks` | Required published API compatibility gate for `frensense-engine` | Compares to the latest published release; compatibility failures require a deliberate version/release policy decision. |
| `cargo-public-api` | Optional if reviewable API snapshots are desired | Requires nightly rustdoc JSON in common workflows; do not duplicate the stable SemVer check without a clear policy. |
| `cargo-machete` | Required stable unused-dependency hygiene check | Review narrow metadata ignores for verified feature-routing or generator uses; delete actual dead dependencies. |
| `cargo-nextest` | Optional when suite time/reporting justify it | Keep `cargo test` for doctests; pilot because its test process isolation can expose assumptions in global-state tests. |
| `cargo-llvm-cov` | Periodic or reporting job | Coverage is execution evidence, not assertion quality. Prioritize security-critical branches rather than an arbitrary global percentage. |
| `cargo-mutants` | Periodic targeted security test-strength check | Begin with fact matching, verdict boundaries, fallback paths, and scan accounting. Run on stable tests in a bounded module selection, not every CI job. |
| Miri | Not a current baseline item | The audited `frensense-engine/src` has no unsafe blocks. If unsafe code is proposed, reassess Miri and require explicit safety justification. Miri needs nightly and only covers executed supported paths. |
| `cargo-udeps` | Optional maintenance task | Nightly-only and can miss some uses; cargo-machete is simpler for routine stable CI. |

Avoid stacking tools that solve the same problem with substantially the same
signal. Keep stable compiler CI as the core gate; nightly-specific tools can
run in a separate, non-blocking or carefully maintained job.

## 6. References

These sources informed the recommendations. Tool setup and current
compatibility should be rechecked when adopting a tool.

### Rust language and project guidance

- [Rust Book: Modules and privacy](https://doc.rust-lang.org/book/ch07-02-defining-modules-to-control-scope-and-privacy.html)
- [Rust Book: Separating modules into files](https://doc.rust-lang.org/book/ch07-05-separating-modules-into-different-files.html)
- [Rust Reference: Visibility and privacy](https://doc.rust-lang.org/reference/visibility-and-privacy.html)
- [Rust API Guidelines checklist](https://github.com/rust-lang/api-guidelines/blob/master/src/checklist.md)
- [Cargo SemVer compatibility](https://doc.rust-lang.org/cargo/reference/semver.html)
- [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html)
- [Clippy CI guidance](https://doc.rust-lang.org/clippy/continuous_integration/index.html)
- [Tokio task `spawn` contract example](https://docs.rs/tokio/latest/tokio/task/fn.spawn.html)
- [Serde attributes and serialized behavior](https://serde.rs/attributes.html)

### Tools

- [rustfmt](https://github.com/rust-lang/rustfmt)
- [cargo-nextest](https://nexte.st/docs/running/)
- [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov)
- [cargo-mutants](https://github.com/sourcefrog/cargo-mutants)
- [cargo-semver-checks](https://github.com/obi1kenobi/cargo-semver-checks)
- [cargo-public-api](https://github.com/Enselic/cargo-public-api)
- [cargo-deny](https://github.com/EmbarkStudios/cargo-deny)
- [cargo-hack](https://github.com/taiki-e/cargo-hack)
- [cargo-machete](https://github.com/bnjbvr/cargo-machete)
- [Miri](https://github.com/rust-lang/miri)

### Large-crate examples

- [Clippy contribution guide](https://github.com/rust-lang/rust-clippy/blob/main/CONTRIBUTING.md) and [lint module registry](https://github.com/rust-lang/rust-clippy/blob/master/clippy_lints/src/lib.rs)
- [Tokio crate root](https://raw.githubusercontent.com/tokio-rs/tokio/master/tokio/src/lib.rs)
- [rustc resolver module tree](https://github.com/rust-lang/rust/blob/main/compiler/rustc_resolve/src/lib.rs)
