---
url: https://frensense.friehub.cloud/changelog.md
description: Release history for Frensense.
---

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Scope.** This file is the changelog of the `frensense` crate (the binary and
consumer library in `src/`): CLI, MCP, LSP, reporting, policy and build
identity. It is what a release tag (`vX.Y.Z`) points at. Changes inside the
workspace crates are recorded in their own changelogs, which version and ship
independently:

* [`frensense-engine/CHANGELOG.md`](https://github.com/Friehub/frensense-v2/blob/main/frensense-engine/CHANGELOG.md) — IR, graphs, taint analysis, checks, harness, `scan` API
* [`frensense-lang/CHANGELOG.md`](https://github.com/Friehub/frensense-v2/blob/main/frensense-lang/CHANGELOG.md) — language specs, rule cards, severities, CWE tables
* [`frensense-bundler/CHANGELOG.md`](https://github.com/Friehub/frensense-v2/blob/main/frensense-bundler/CHANGELOG.md) — `.frc` format, corpus bundling, `lint`, embedded default pack
* [`frensense-packgen/CHANGELOG.md`](https://github.com/Friehub/frensense-v2/blob/main/frensense-packgen/CHANGELOG.md) — the generated built-in vocabulary behind the default pack

Sections below `0.8.0` predate that split and are the combined release
narrative of the tagged binaries. `frensense-devtools` is an unpublished
harness and keeps no changelog.

## \[0.10.0]

This release ships `frensense-engine` 0.18.2, `frensense-lang` 0.10.2,
`frensense-bundler` 0.12.1 and `frensense-packgen` 0.8.4. The detectors below
are new in those crates; the engine changelog carries the implementation
detail and the language changelog carries the rule cards.

### Added

#### Money and finance

* **Six monetary-precision checks across TypeScript, Python, Go, Rust and C.**
  The new `money_precision` checker targets the arithmetic mistakes that
  AI-written finance code repeats. `money_float_storage`
  (`check.money-float-storage`, CWE-682) reports money declared or parsed as a
  binary float; `money_float_equality` (`check.money-float-equality`,
  CWE-697) reports exact equality between monetary values;
  `money_currency_mixing` (`check.money-currency-mixing`, CWE-682) reports
  arithmetic or comparison between different ISO currencies
  (`usdAmount + eurAmount`); `money_integer_division`
  (`check.money-integer-division`, CWE-682) reports integer division of a
  monetary amount while leaving unit-scale divisors (`1`, `10`, `100`,
  `1000`) alone; `money_rounding_drift` (`check.money-rounding-drift`,
  CWE-682) reports a rounded monetary division whose parts no longer sum to
  the total (`round(total / parts, 2)`); and `money_truncation`
  (`check.money-truncation`, CWE-681) reports floor/trunc/int conversion of a
  fractional amount. Money-ness and currency propagate through copies,
  arithmetic and calls, and explicit minor-unit names (`amountCents`,
  `price_minor`) and integer comparisons stay silent. No rule branches on the
  language; one lowering plus one checker covers all five (`frensense-engine`
  0.18.2, `frensense-lang` 0.10.2).

#### Route authentication

* **A TypeScript route handler with no effective login check is reported.**
  `route_auth_missing` (`check.route-auth-missing`, CWE-306 / CWE-862)
  reports a handler that performs a sensitive action without an
  authentication guard. Sensitivity is structural — a mutating HTTP method, a
  DB/ORM finder, a sink signature, a privileged route name, or request-field
  access — and a guard counts when it is an entry middleware (`router.use`,
  the Express middleware argument), a NestJS decorator such as
  `@UseGuards(AuthGuard)`, a Next.js/Express auth middleware, or an
  auth-conditioned branch that rejects and exits before the action. Login,
  signup, password-reset and health routes stay silent because they are
  intentionally public. The check reads the default pack's
  `auth_guard_hints` / `credential_context_hints` through the shared
  `FactTable` matcher (`frensense-engine` 0.18.2, `frensense-lang` 0.10.2,
  `frensense-packgen` 0.8.4).

#### AI-mistake pack

* **Predictable randomness in authentication code is reported.** `Math.random()`
  in JS/TS and the Python `random` module are now `weak_random` (CWE-330,
  `high`) when the enclosing function or parameter names a credential, so a
  reset token or session id built from a PRNG is flagged and a UI jitter is
  not (`frensense-packgen` 0.8.4, `frensense-lang` 0.10.2,
  `frensense-engine` 0.18.1).
* **IDOR corpus families can now be taught and replay-certified.** The bundle
  gate rejects passenger voters, non-attributable twin rewrites and guards
  that are not proved against the authenticated principal, and proposes
  language-scoped IDOR finder facts for `authz.*` corpus families
  (`frensense-bundler` 0.12.1). A guarded negative no longer carries a
  duplicate `Idor` taint finding (`frensense-engine` 0.18.2).

### Changed

* **Bundle format 14.** A learned weak-crypto fact now carries the language it
  was taught in, so a bundle built by this release needs this release or newer;
  an older binary refuses it by the envelope version rather than misreading the
  payload. Existing bundles keep loading, and unscoped facts keep their
  previous behavior (`frensense-bundler` 0.12.1).
* **A finding says which call operand it came from, without a magic number.**
  `--explain-json` wrote `arg_slot: 18446744073709551615` for a method's
  receiver, a value that is not an argument position and does not exist on a
  32-bit host (#282). The field is now `null` for a receiver and the argument
  position otherwise, and `--explain` prints `(receiver)` next to the operand.
  `frensense-engine` 0.17.0 carries the type change (`ArgSlot`).

#### Repository & Release Tooling

* **The workspace is formatted with the rustfmt CI actually runs.**
  `cargo fmt --all -- --check` had been failing on the `0.8`-series feature
  branches: 28 files had drifted from current stable rustfmt (glob-import
  ordering, single-line `assert!` arguments, blank lines, and mis-indented
  imports inside `#[cfg(test)]` modules). The sweep is formatting-only; the
  file-size baseline is re-locked at the smaller counts it produced
  (`src/reporter.rs` 996 -> 995, which also keeps it under its cap), and no
  baseline number was raised.

* **Route-auth extraction lowered two oversize files.** Moving route
  metadata out of `frensense-engine/src/harness.rs` and decorator extraction
  out of `frensense-lang/src/spec.rs` into their own modules shrinks the
  file-size baseline entries from 944 to 637 lines and from 1233 to 1217
  lines, with no new file over the 500-line cap.

* **AI-code and agent-skill failure modes are mapped to default-pack
  candidates.** `docs/AI_CODE_BUG_CLASS_REPORT.md` collects the measured
  evidence (real-world vibe-coded app audits, model benchmarks, package
  hallucination, and agent-skill/harness studies), separates what the current
  default pack already covers from the gaps, and ranks the next detector
  classes — route auth coverage, insecure security defaults, mass assignment,
  client-side DB/RLS, LLM output to sink, and Zip Slip — plus the separate
  agent-artifact track that needs a Markdown/YAML/shell frontend.

### Fixed

* **Learned weak-crypto rules no longer fire across languages.** A fact
  learned from a Python corpus family (`fast_hash`, `app.run`) no longer
  reports on a TypeScript call with the same name; the rule carries the
  learning language (`frensense-engine` 0.18.0, `frensense-bundler` 0.12.0).
  Older bundles that carry no language keep their previous unscoped behavior.
* **A policy rule name can no longer collapse to its last segment.** A pack
  entry for `Math.random` no longer fires on an unrelated `rng.random()`
  (`frensense-engine` 0.18.1).

## \[0.9.5]

### Added

* **A finished scan says what it could not conclude.** The text report now
  ends with two lists, printed by every complete scan whether or not it
  decided every site. `Undecided Sinks` names the sink sites whose walk
  reached no verdict, with file and line, instead of only counting them in a
  caveat. `Knowledge Gaps` names the calls the engine has no fact for (the
  walk flowed through them, assuming the result carries its arguments), then
  the bundle download page, since a `.frc` rule bundle is what teaches a
  missing fact. Sites print relative to the scan target, so the reader does
  not re-read the checkout prefix on every row. Both lists are capped at
  `frensense-engine::telemetry::REPORT_SAMPLE` (8), the same bound the funnel
  uses for its busiest unmatched callees, and `--explain` prints every
  entry of both; the callee data is `ScanResult::knowledge_gaps`
  (`frensense-engine` 0.16.0).
* **Object-level authorization checks (`check.authz-object-access`,
  `check.authz-object-access-contradicted`).** Flags request-keyed object
  finder loads lacking an ownership check or owner-scoped query (CWE-639 /
  CWE-862), and ownership checks that compare the record's owner against
  another caller-controlled request field (CWE-863), across Python, Rust, Go,
  and JS/TS (`frensense-engine` 0.12.0 / 0.14.0, `frensense-lang` 0.10.1).
* **Cross-runtime HTTP route boundary check
  (`check.http-boundary-unmatched-route`, `Hygiene` tier).** Merges served
  routes, router mount prefixes, and client HTTP requests across every
  language in a project scan and reports client requests (literal paths,
  constructed/interpolated URLs, and `{ url }` options objects) that match no
  served handler (CWE-436; `frensense-engine` 0.12.0 / 0.13.0, `frensense-lang`
  0.10.1).
* **Route-declared path parameters are taint sources.** Path parameters on
  Express, NestJS, Next.js, Flask/FastAPI, and Go (`gin`/`echo`/`chi`/`fiber`)
  route handlers now seed taint for their handler bodies (`frensense-engine`
  0.12.0).

### Fixed

Three false negatives reported with exact reproducers are closed
(`frensense-engine` 0.16.0, `frensense-lang` 0.10.1).

* **A tuple assignment binds each name to its own element.** `a, b = q, "x"`
  gave both names the last element, so a query built from `a` went unreported
  (#196). A returned tuple (`return q, "x"`) now carries the taint of every
  element to the caller that unpacks it.

* **A comprehension evaluates its element.** `["SELECT " + q for _ in
  range(2)]` lowered no element expression at all, so `qs[0]` was clean
  (#197, Python case; the JavaScript `.map` form is still open).

* **Not fixed, recorded:** lowering `try`/`except` as a branch instead of
  straight-line code (#195) fixes the reported shape but loses the
  cross-function flow into a body's parameters, so it stays open.

* **A finding names the slot it reached.** The flow summary formatted the raw
  slot number, and a method call's receiver is stored as `usize::MAX`, so a
  report read `flows to `Open` (argument 18446744073709551615)`. The slot now
  goes through the one label the other surfaces already use: `(receiver)` or
  `(arg 3)`. The JSON `arg_slot` is unchanged, and `arg` beside it is the
  label.

* **Short-circuit control flow, slot scoping, and C/Go false-positive fixes.**
  Short-circuit `&&` / `||` operands with side effects lower as conditional
  branches (removing false leak and double-free reports such as in zlib),
  `argv` is no longer a C taint source, `http.Redirect` / `ExecuteTemplate` /
  `setPrototypeOf` narrow to their attacker-controlled slots, framework
  plumbing reads (`req.app`, `req.next`) stop carrying request taint, and
  mutually recursive call-graph cycles retain conservative pass-through edges
  (`frensense-engine` 0.14.0–0.16.0).

On the CVE corpus the release reports 157 findings over 152 cases (was 160):
two `check.authz-object-access` findings on non-query comprehension lines
(`[p.id for p in posts]`) were false positives, and one `taint.path-traversal`
reached a method receiver (the slot this release no longer prints as a
number). The five real-repository scans are unchanged (7 findings).

## \[0.9.4]

### Added

#### Repository & Release Tooling

* **Real-codebase results are published next to the OWASP scorecard.**
  `frensense-bench/suites/real_repos.py --summary <file>` now writes the
  per-repository table the docs page reads: pinned commit, file count, wall
  time, peak RSS, finding count and the top rules. The benchmark workflow runs
  it for every project in `frensense-bench/repos.toml` after the OWASP suite
  and publishes the result to `/benchmarks/repos.json`, where the new
  `<RepoBenchmarks />` section on the Benchmarks page renders it. Unlike the
  OWASP score there is no committed fallback: a number without the run that
  produced it is not shown, and the page says where to get one.
* **Every PR benchmarks the binary's findings on real codebases.**
  `.github/workflows/findings-benchmark.yml` builds `frensense` and runs
  `.github/scripts/findings-benchmark.py --check`, which scans the pinned
  projects in `frensense-bench/repos.toml` (flask, express, zlib, gin, axum by
  default) at their exact SHAs and diffs every finding against
  `frensense-bench/findings-baseline.json`. Findings are identified by
  `repo::file::symbol::rule`. A finding that disappears fails the job as a
  recall regression; a new one fails it too, so a detection change reaches
  review with the finding attached rather than after a release. The current
  baseline is 23 findings across 5 repos and the check takes about ten seconds
  once the checkouts are cached; the pinned list is `repos.toml`, so extending
  coverage is a data edit.
* **The docs site renders Mermaid diagrams.** `.vitepress/config.mts` wraps the
  VitePress config with `withMermaid`, so a `mermaid` fence becomes an SVG
  instead of a highlighted code block; the guide's twin-example flow had been
  shipping as diagram source. The `.frc` format-version check now looks up
  `BUNDLE_VERSION` anywhere under the bundler's `format` module (the constant
  moved into a submodule when that file was split), and the purity ratchet
  resolves a file module's own subdirectory (`foo.rs` -> `foo/`) when it walks
  `#[cfg(test)] mod` trees, so the test tree under `facts/tests/` is no longer
  counted as engine debt.
* **The bundle guide's format version is checked during the docs build.**
  `docs-site/bundles.md` displays the envelope version from
  `frensense-bundler`; the docs build now fails if that page drifts from
  `BUNDLE_VERSION`.

### Fixed

* **Policy findings are now opt-in and carry evidence metadata.** `--policy`
  outputs only repository/corpus policy findings; it excludes taint,
  structural security, and health findings. Checker advisories carry
  `provenance:*` tags and use a documented heuristic confidence score; taint
  advisories retain their flow-proof confidence. Policy mode includes
  informational findings by default; an explicit `--severity` remains the
  requested floor.

* **`--hygiene` is now a health-only mode, including low-severity findings.**
  Hygienic checks such as `function_complexity` were previously combined with
  vulnerability reporting and could be hidden by the default warning floor.
  `--hygiene` now outputs only hygiene-tier findings, while the no-flag scan
  reports the normal vulnerability tiers. `--severity` is still honored as an
  explicit floor; without `--severity`, health mode includes low/informational
  hygiene findings instead of applying the vulnerability warning floor.

## \[0.9.3]

### Added

#### Telemetry contract and notice

* **One telemetry shape, one builder.** The JSON report's `analysis` object, the
  `--profile-out` document and the MCP `analysis` block were three hand-built
  objects with three name sets for the same numbers. `src/cli/telemetry.rs`
  now builds all of them, and `--profile-out` writes
  `{schema_version, kind, collection, producer, telemetry}` where `telemetry` is
  byte-identical to a report's `analysis`.
* **The payload names the scan.** `analysis.target` records the path the scan was
  given - `.` for `frensense .` - under the same redaction policy, so a profile is
  attributable to the tree it measured.
* **The payload declares itself.** `analysis.collection` is always `"local"`
  and `analysis.redaction.paths` records how much of a path was kept, so a
  reader does not have to find a doc page to learn either. The payload is
  versioned by `analysis.schema_version` (`1`) independently of the report
  envelope, and a committed key-inventory test fails when a field is added
  without updating it.
* **`FRENSENSE_TELEMETRY_PATHS=absolute|relative|basename`** decides how much of
  a path the payload keeps. Default stays `absolute`; an unrecognized value
  falls back to `absolute` rather than widening redaction.
* **A terminal notice and a docs page.** `docs/TELEMETRY.md` and a README
  paragraph state what a report records, that it never leaves the machine, and
  how to redact a profile before attaching it to a bug report. An interactive
  text scan also prints one line on stderr naming the payload and the redaction
  switch; `--json`/`--sarif`/`--github`, a redirected stderr and
  `--no-progress` stay silent. The scan summary carries a `Telemetry:` block
  saying where the payload is, and a `Telemetry File:` line names the
  `--profile-out` path so it is never mistaken for the report file. The caveat
  box no longer repeats the pointer.
* **MCP carries the moved keys too**: `analysis.coverage.files_analyzed` and
  `analysis.coverage.functions` replace the top-level `files_analyzed`-style
  aliases.

### Changed

* **`analysis` key renames (report schema `2` -> `3`).** `timings` -> `phases`,
  `truncations` -> `caps`, `coverage.files_scanned` -> `coverage.files_analyzed`,
  and the capped arrays now say so: `failed_files` -> `failed_files_sample`,
  `partial_files` -> `partial_files_sample`, `no_sink_files` ->
  `no_sink_files_sample`, `funnel.unmatched_callees` ->
  `funnel.unmatched_callees_sample`. `analysis_incomplete[]` and
  `unsupported_source_files.files` are redacted by the same policy.

#### Repository & Release Tooling

* **Public API snapshots are committed.** `api/<crate>.txt` lists every public
  item of `frensense`, `frensense-engine`, `frensense-lang` and
  `frensense-bundler`, generated by `.github/scripts/public-api.sh` (`make
  public-api`) from stable rustdoc JSON with `cargo-public-api` 0.52, no nightly
  toolchain. CI's new `public-api` job fails when they are stale, so every
  change to the exported surface shows up as a diff. They replace the old
  git-ignored `PUBLIC_API.txt`.
* **File-size ratchet.** `.github/scripts/file-size-ratchet.py` fails a new Rust
  file over 500 lines and any of the 63 files already over it that grows.
  Wired into CI and `local-ci.sh`.
* **Agent contract.** `AGENTS.md` gains §1B (extend existing API before adding;
  a breaking change must shrink the public surface), §1C (module and function
  size) and §1D (leave warnings lower than you found them).
* **Rust API docs are published** at `/rustdoc/` on the docs site by the
  docs-deploy workflow (`cargo doc` for the four publishable crates), linked
  from the site header, footer and home page.
* **Home page.** The install cards have copy buttons. The "SLSA L3 provenance"
  claim is removed from the GitHub Releases card, and the installation page no
  longer promises a provenance file, until the release assets are checked.
* **The v1 documentation archive renders under `/v1/` again.** The frozen v1
  build hard-codes root-absolute URLs (`/assets/...`, `href="/"`), so every
  stylesheet, script and in-page link resolved to the v2 site once the archive
  was served from a subdirectory and the pages rendered unstyled. The deploy
  now re-roots the roots the v1 build emits, and the release note for this
  version is written in `docs-site/whats-new.md`.

### Fixed

* **Files the default rules skip are now reported, and the scan is `partial`
  when they held source (#172).** The walk silently dropped `build`, `vendor`,
  `out` and `cache` directories, files over 500 KB and minified bundles, so a
  project with real code in `cache/` could read `complete` with most files
  never scanned. The report now carries `coverage.files_excluded`,
  `coverage.excluded_by_reason` and `coverage.excluded_sample` (path, reason,
  source-file count); excluded source files count in `files_found` and
  `files_not_analyzed`, and the text report names what was skipped.
  Dependency and tool directories (`node_modules`, `target`, hidden
  directories) are listed but not counted as a gap. New flags:
  `--include-dir <name>` scans a directory a default rule would skip, and
  `--no-default-excludes` scans everything. The MCP audit report is unchanged.
* **Findings that cannot be located are counted, not dropped (#173).** Two
  places in the runner discarded a finding without a trace when its file was
  unknown; they now add to `analysis.suppressed` under `unlocated-finding`
  (see the engine changelog).
* **Angular templates see the values their parents and construction sites
  supply (gap issues 20 and 21).** A template was lowered with only its
  component class's defaults, so an `@Input()` field set by
  `<app-hero [raw]="req.query.q">` or a constructor parameter property filled by
  `new HeroComponent(san, req.query.q)` linked to a benign default and a
  sanitizer bypass on it stayed silent. `src/engine/project` now indexes the
  scanned files once - selector to class, `[field]="expr"` bindings, `new
  Class(...)` arguments - and widens the scope it hands the lowering engine, so
  both shapes flag while a constant binding, and a component nothing supplies,
  keep their safe default.
* **A value passes down more than one component level.** The widening read
  only the parent class's own fields, so `shell -> root -> hero` stopped at
  `root` when `root`'s `url` was itself supplied by
  `<app-root [url]="req.query.q">`. The scan now follows the chain: for every
  identifier a binding expression reads it also looks up the bindings on that
  component's selector, recursing until a component repeats, so a value three
  levels deep reaches the field that reads it.

## \[0.9.2]

### Changed

* **The report no longer says "clean".** A static analysis can show what it
  found and what it covered; it cannot show that code is safe, and a single
  verdict for both invited exactly that reading. The `clean` boolean is gone
  from the JSON envelope and from `analysis`, the MCP tools no longer return
  `clean`, and `analysis.taint.clean` is now `analysis.taint.no_source` (the
  same count: sink arguments whose backward walk found no source, which is a
  statement about the walk). `ScanStatus::clean` stays unchanged for source
  compatibility, but no report surface calls it; the run's status is computed
  from the scan and its coverage. The summary's
  no-findings label is `No findings reported`, qualified as before when
  nothing was recognized, a file was not analyzed, a site stayed undecided, or
  findings were dropped below the confidence threshold. Read `advisories` and
  `analysis.coverage` instead. The removed and renamed keys move
  `REPORT_SCHEMA_VERSION` to 2; no public Rust item changed shape, so this is a
  patch release.
* **A file the scan did not analyze makes the status `partial`.** Previously a
  scan could report `complete` while the walk had skipped source files in
  languages the engine cannot read or files that failed to lower; that gap now
  shows up in the status itself, not only in `analysis.coverage`.

### Fixed

* **`analysis.verdicts.clean` is now `analysis.verdicts.no_source`**, and the
  top-level `clean` and `analysis.clean` keys are removed.
* **`FRENSENSE_LOG` selects the filter.** Setting it installed a subscriber
  that still read `RUST_LOG` for its directives, so `FRENSENSE_LOG=debug` had
  no effect. The variable's value is now used as the `EnvFilter` directive,
  the bare on-spellings (`1`, `true`, empty) mean `info`, and `--trace` is the
  same as `FRENSENSE_LOG=info`. `--trace` is listed in `--help`.
* **A bundle that withholds sanitizers now says so.** A bundle whose sanitizers
  are withheld at load (a pre-class-scope v7 bundle, or a trust tier that may
  not ship them) now says so on stderr: "N sanitizer fact(s) in this bundle
  were not applied: ...". Withholding keeps findings visible but returned
  false positives with no explanation. `bundle info` prints the same note and
  `--json` gains `sanitizers_withheld`.
* **A guard-style sanitizer is audited like a call-style one.** A guard that
  silences a sink now records a `SanitizerSuppression` on the finding, so
  `--show-suppressed` names the bundle fact behind the cut instead of leaving
  it invisible.
* **`corpus lint` C007 flags a class the engine never resolves.** A family
  whose class id is not one the engine resolves for a sink is warned about,
  with a nearest-class hint (`redirect.open` -> `net.open_redirect`), because a
  sanitizer learned from such a family is scoped to a class that never matches
  and can never cut.
* Clippy ratchet baseline: `print_stdout` 201 to 203 and `print_stderr` 59 to
  60 for the new user-facing lines; engine `type_complexity` 37 to 35.

## \[0.9.1]

### Added

* `--show-suppressed`: the explain record of a silenced argument names the
  bundle sanitizer fact that cut it and the classes it was proven for.
* `--disable-rule <RULE>` and `--only <RULE>` (repeatable), and the `[rules]`
  table in `.frensense.toml` (`disable` / `only`): report-wide rule selection
  that leaves the underlying bundle facts installed.
* `--config <PATH>`: select the config file a run reads instead of the
  discovered one.
* A suppression reason in `--explain`, and the CWE split on its own line in
  the text report.
* Bundle trust and policy metadata now reach reporting: the runner applies the
  bundle's sanitizer class scopes to the installed fact table and stamps each
  learned policy's declared (trust-capped) tier.

### Changed

* **Legal notices.** Every source header and the SARIF `informationUri` now
  point at `friehub.cloud` and `frensense.friehub.cloud`; they pointed at
  `friehub.com`, a domain Friehub does not own. "All rights reserved" is gone
  from headers (it contradicts a GPL release), and "Commercial use requires a
  separate license" is replaced by what is true: use in a proprietary product
  without GPL obligations needs a separate licence. `LICENSE` is the verbatim
  GPLv3 text again; the dual-licensing statement, the MITRE CWE attribution and
  the names notice live in the new `NOTICE`.
* Added `SECURITY.md`, `THIRD_PARTY_LICENSES.md` (generated by `cargo about`
  from `about.toml`), and `scripts/relabel-copyright.py`, which rewrites the
  copyright holder in one command when Friehub is incorporated.
* `CLA.md`: "Friehub" is defined for the period before incorporation, and the
  licence may be assigned to a successor entity.

## \[0.9.0]

### Added

* **The scan summary lists every stage the scan went through** (parse and
  lower, graph, checks, taint, report) with what each consumed and produced, so
  an empty or slow stage is visible without a flag. Each figure is measured:
  the graph line counts the value-flow nodes, edges and cross-function edges the
  taint phase walked, and the taint line follows the call sites
  (`1,889 call(s) -> 17 sink call(s) -> 23 argument(s) walked`). The same
  numbers are in the JSON report under `analysis.graph` and
  `analysis.funnel`.
* **`--explain` names the library calls the walk flowed through.** A flow that
  ends without a source may have crossed a call the engine has no model for;
  the backward walk follows such a call into its arguments on the assumption
  that its result carries them. The report now prints those as
  `flowed through: \`callee\`\` instead of folding them into the stop sites, and
  the reason names them, so silence caused by a missing source or propagation
  entry is traceable to the call that hid it.
* A method call's receiver reads as `receiver` rather than a 20-digit slot
  number, in the `--explain` text and as the new `arg` field of
  `--explain-json`.
* `--explain` prints the pipeline behind the summary's taint line: how many
  call sites were skipped before matching (and why), how many matched no sink
  fact, how many armed a sink, and how many findings each reporting-gate reason
  dropped. Standard-library adapters (`iter`, `collect`, `map_err`, ...) are no
  longer named as flowed-through calls, so that list is the library calls the
  engine really has no model for. The pipeline block also prints the busiest
  callees that matched no sink fact with their call counts, so `not_a_sink`
  points at the vocabulary to teach rather than only a number; the same list is
  under `analysis.funnel.unmatched_callees` in the JSON report.

### Changed

#### Repository & Release Tooling

* **The docs workflow no longer opens a second Pages deployment.**
  `docs-deploy` both pushed the built site to `gh-pages` — this repository's
  Pages source (`build_type: legacy`) — and ran `actions/deploy-pages` over an
  artifact of the same tree. Every push therefore started GitHub's branch build
  *and* an Actions deployment for the same site; whichever lost the race failed
  with `Deployment request failed ... due to in progress deployment`. The
  `punycode` `DeprecationWarning` printed just above it came from the action's
  own bundled dependencies and was unrelated to the failure. The artifact
  upload and the `deploy-pages` job are removed, along with the now-unused
  `pages: write` / `id-token: write` permissions; the branch push is the
  deploy. `ci.yml`'s benchmark-dashboard publisher now joins the shared `pages`
  concurrency group, so the docs and benchmark pushes cannot overlap either.

* **`publish-cargo` publishes from the release commit, not from the tag.**
  The `v0.9.0` re-run checked out `refs/tags/v0.9.0`, which names the merge
  before the `frensense-lang` 0.8.2 bump, and published the crates that older
  tree considered pending: `frensense-lang` was absent from the set (its
  manifest says 0.8.1 there, which is on crates.io), so
  `cargo publish -p frensense-engine` resolved the registry's 0.8.1 and the
  tarball failed verification with 80 errors (`jump_kind`, `LiteralShape`,
  `function_params` and the rest of the node-kind vocabulary missing). A tag
  cannot carry the fix - it is cut once and never moves - so this job now
  checks out the commit `gate` resolved, the same commit the pending matrix
  runs on, while `build-native`, `publish-npm` and `github-release` keep
  shipping the tag's artifacts.

* **The clippy debt baseline records what the refactor removed.** Four
  functions the `too_many_lines` lint flagged were split along the seams they
  already had (`Steensgaard::analyze`'s field-representative synthesis,
  `Svfg`'s formal-parameter registration, `ProgramSvfg`'s object-root cache,
  `LoweringContext::visit_composite`'s child lowering), which took
  `frensense-engine::clippy::too_many_lines` from 25 to 20 sites and
  `indexing_slicing` from 177 to 168. `clippy-ratchet.py --update` rewrote
  `.github/scripts/clippy-baseline.json` with the measured counts (973 sites in
  62 pairs), so the removed debt cannot creep back in unnoticed. Deleting the
  forward engine's 1,343 test lines (#147) then took the total to 969
  (`indexing_slicing` 168 → 164).

* **The workspace manifests stop warning, and `frensense-devtools` joins the
  lint contract.** Four members (`frensense`, `frensense-lang`,
  `frensense-engine`, `frensense-bundler`) set `package.homepage` to the same
  URL as `package.documentation`, which cargo's `cargo::redundant_homepage`
  lint reported on every build; the key is removed and `documentation` is the
  one link. `frensense-devtools` was the only member without
  `[lints] workspace = true` (`cargo::missing_lints_inheritance`), so the deny
  tier and the clippy budget never applied to the probe binaries; it now
  inherits the set. That surfaced 42 diagnostics the unpublished harness had
  never been measured against (`print_stdout` 21, `unwrap_used` 9,
  `expect_used` 4, `float_arithmetic` 3, `indexing_slicing` 3,
  `print_stderr` 2), which `.github/scripts/clippy-baseline.json` now records
  as existing debt rather than rewriting probe code in a metadata commit: the
  same shape `frensense-packgen`'s baseline already carries for its printing
  binary (`print_stdout` 2, `print_stderr` 9). No behaviour changed, and no
  baseline number for another crate moved.

* **The last broken intra-doc links are resolved.** Documenting every member
  with `-D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links`
  reported eight errors in three crates. `FrensenseFinding::identity` linked
  `stable_fingerprint`, which is `pub(crate)`; `frensense-bundler`'s `format`
  module linked `LearnedFactEntry` by bare name (it lives in another crate) and
  `BundlePayloadV5` linked the private `LearnedFactEntryV5`; `frensense-packgen`
  linked three private modules (`data`, `vocab`, `role_map`), `FactTable` by
  bare name and `default_bundle_bytes` from another crate. The two public
  cross-crate types now carry their full engine path, and private or foreign
  items read as plain code spans instead of dead links. `cargo doc` for all six
  members finishes with no errors and no rustdoc warnings.

### Fixed

* **Dropped findings below confidence threshold correctly reflected in reports.**
  When findings are suppressed or dropped below the confidence threshold, CLI reports
  and MCP `scan_file` accurately report `Status: No findings ({N} dropped below confidence threshold)`
  and gate `clean: false`, avoiding misleading `Status: Clean` reporting on uncertain scans.

* **Polyglot workspace completion telemetry.** Unsupported files in a polyglot tree
  no longer cause `telemetry.is_complete()` to mark healthy scans as `Partial` when
  supported files have been successfully scanned (`input.scanned > 0`).

* **Sinks the binder and the sink matcher used to drop now report.** A scan
  reaches values it could not bind before - a destructured or rest parameter
  (`function run({ h }: Opts)`), a destructuring assignment (`({ a } = rhs)`),
  a nested pattern, and a Go parameter, which was never bound at all, so
  `*http.Request` never reached the source classifier - and matches a sink
  written as a property assignment (`el.innerHTML = user`) or a JSX attribute
  such as `dangerouslySetInnerHTML`, which the sink matcher did not look at.
  Each shape is **0 -> 1** finding on its reported reproduction, with its
  static counterpart staying clean; the mechanism and the per-shape
  measurements are recorded in `frensense-engine/CHANGELOG.md`.

* **`--severity` and the MCP `severity_threshold` accept the same six labels,
  and reject anything else.** The two surfaces previously had different
  vocabularies: the CLI hard-errored on `--severity high` while the MCP tools
  passed unknown strings to a parser that mapped them to `info`, the least
  restrictive floor, so a client that used a corpus label silently received
  every finding. The CLI now accepts `critical`, `high`, `medium`, `warning`,
  `low` and `info` through `frensense-lang`'s one mapping, and
  `frensense_audit`, `frensense_diff` and `frensense_scan_file` return
  `{"clean": false, "advisories": [], "error": "unknown severity level ..."}`
  before scanning. The MCP schemas advertise all six labels.

* **Corpus and bundle severity reach the report.** A checker finding's
  fact-authored severity now outranks the rule registry's default: a corpus
  `severity: info` no longer reports as `warning`, a bundle can demote a
  critical registry rule with `warning`, and `health`'s `low` findings are
  `info` instead of `warning`. A matched bundle pattern still overlays both.
  The mechanism is recorded in `frensense-engine/CHANGELOG.md` and the shared
  vocabulary in `frensense-lang/CHANGELOG.md`.

### Removed

Code in the consumer library with no caller anywhere (verified by search over
every crate and the binary), plus thin wrappers that only tests reached, so
that tests now exercise the function production calls:

* `Reporter::to_markdown` and `to_markdown_detailed` (no output format used them).
* `Reporter::to_sarif`, `to_sarif_detailed` and `describe_path_step`: use
  `to_sarif_with_coverage` and `describe_step`.
* `cli::reporting::{print_results, print_results_detailed, print_results_with_skips,
  print_scan_summary, print_scan_summary_detailed, json_report,
  json_report_with_telemetry}` and the empty stub `apply_filters`: use
  `print_results_with_coverage`, `print_scan_summary_detailed_with_coverage`
  and `json_report_with_coverage`.
* `cli::options::get_input_path` (use `get_input_paths`).
* The orphaned `frensense-providers` crate (1,558 lines, not a workspace member
  and importing engine modules that no longer exist, so it could not compile).
  It is recoverable from git history; a replacement should be designed against
  the current engine rather than revived from that tree.

## \[0.8.2]

### Added

* **The report now says how much of the tree it actually covered.** A scan
  that analyzed 3 of 40 files could print `Status: Clean` and
  `Analysis Complete: No findings.` — the same words as a scan that read all
  40 and found nothing. Three gaps were open at once: the status ignored the
  taint engine's undecided sites, the text summary's `Files Scanned` ratio
  used *submitted* (supported) files as its denominator, and a scan that
  recognized no dangerous operation at all was indistinguishable from one
  that inspected every operation and cleared it. Measured on the 1,230-file
  OWASP Benchmark for Python, the old report said `status: complete` while
  **622 files yielded no recognized sink site** and **19 sink sites ended
  `Unknown`** — the scan had no basis to call that tree clean. The summary
  now prints:
  * `Files Scanned: N/M`, where `M` is every source file the walk found —
    supported files plus source files in a language with no spec (the
    denominator used to be `submitted`, so a polyglot tree reported `N/N`).
  * `Not Analyzed: K (U unsupported language, F failed)`, so the gap has a
    reason.
  * `Sink Sites`, `Not Recognized` and `Undecided`, derived from verdicts the
    engine already produced (`ScanResult.located` and
    `located_checker`) — no engine change, no second analysis pass.
    The one-line status is qualified: `Clean` now requires a completed scan,
    every recognized sink site decided, and no source file left unanalyzed;
    otherwise it prints `No findings (nothing recognized)`,
    `No findings (K of M source files analyzed)` or
    `No findings (N site(s) undecided)`.
* **`--explain` lists the files the scan never saw.** Besides the existing
  "why the engine stayed silent about a sink it saw" records, `--explain`
  now prints a coverage section: `Coverage: N/M source file(s) analyzed`, the
  unsupported languages with counts and a path sample, files that failed to
  read/parse/lower, analyzed files that yielded no recognized sink, and the
  sink sites the backward walk could not decide. The lists are capped at 25
  entries, matching the engine's telemetry sample cap.
* **MCP tools report the same denominator.** `frensense_scan_file`,
  `frensense_audit` and `frensense_diff` now return an `analysis` object
  (`status`, `coverage.files_found`/`files_analyzed`/`files_not_analyzed`/
  `files_unsupported`/`files_failed`, `sink_sites`, `unresolved_sites`,
  `no_sink_files`, `unresolved_sample`). `clean` is no longer only
  `advisories.is_empty()`: it also requires a completed analysis, every
  recognized sink site decided, and no source file left unanalyzed, so an
  agent gating on `clean` is never told an unanalyzed tree is safe. The tool
  descriptions and the `message` field explain what a clean answer rests on.
* **SARIF carries coverage to CI.** `runs[].properties.frensense.coverage`
  now includes `files_found`, `files_analyzed`, `files_not_analyzed`,
  `files_unsupported` and `files_failed` next to the sink-site counts, and
  `runs[].invocations[].toolExecutionNotifications` adds a warning when
  source files were not analyzed and a note when analyzed files contained no
  modeled sink. `runs[].results` is unchanged, so code-scanning consumers
  that ignore notifications keep every finding.

#### Repository & Release Tooling

* **A runnable example teaches the corpus → bundle → scan loop.** The README
  told readers to build a `.frc` from pairs of vulnerable and fixed examples
  but shipped no complete example: `examples/` held one unrelated engine repro,
  and the only corpus family (`corpus/python/weak_random`) is a private asset
  with no held-out pair. Added `examples/notes-app/app.py`, a small Flask notes
  service with four bugs the built-in pack catches (SQL injection, path
  traversal, open redirect, weak password hash) plus an unguarded
  `delete_note` call it does not, and `examples/corpus`, a policy family
  (`authz.missing`, CWE-862) with training and held-out twins.
  `examples/README.md` walks through `frensense lint`, `frensense bundle`,
  `frensense bundle info`, and the before/after scans: 5 findings bare, 6 with
  the bundle, the held-out positive firing and the held-out negative silent.
  The root README points at it in one line.

### Changed

* **`analysis.clean` and the honest denominator in the JSON report.**
  `--format json` now carries `analysis.clean` and, under
  `analysis.coverage`, `files_found`, `files_not_analyzed` and
  `files_unsupported` alongside the existing `files_submitted` /
  `files_scanned` / `files_failed`. Additive fields only; `status` keeps its
  meaning (`complete`/`partial`/`failed`) and no key was renamed, so
  `REPORT_SCHEMA_VERSION` stays at 1.
* **API additions are additive.** `Coverage` and `UnresolvedSite` live in
  `frensense::policy`; `Engine::take_coverage()` exposes the per-run
  accounting. The new rendering entry points
  (`print_scan_summary_detailed_with_coverage`,
  `print_results_with_coverage`, `print_explain_coverage`,
  `json_report_with_coverage`, `Reporter::to_sarif_with_coverage`,
  `Reporter::to_markdown_detailed`, `mcp::diff::run_diff_detailed`) are
  siblings; `print_scan_summary_detailed`, `json_report_with_skips`,
  `Reporter::to_sarif_detailed`, `DiffScanOutcome` and `run_diff` keep their
  published signatures and delegate, so `0.8.1` consumers compile unchanged.

#### Benchmarks

* **The OWASP scorecard is published instead of pasted.** The README and
  `docs/BENCHMARKING.md` carried a hand-copied table (31.0% / 38.1% / 7.1%,
  172 / 55 / 280 / 723) that went stale the moment the engine moved. The
  benchmark workflow now writes a slim `benchmark.json` (provenance, totals and
  per-CWE rates) to gh-pages `/benchmarks/` on every `main` push and release
  tag, and the Benchmarks docs page renders it with a new
  `BenchmarkScorecard` component. The scorecard itself now carries
  `version`, `commit`, `generated_at`, `elapsed_s`, `workers` and `bundle` in
  its `meta` block, so a published number can be traced to the run that
  produced it. README and guide prose link to the page; the committed
  `docs-site/public/data/benchmark_scorecard.json` is only the local-preview
  fallback. The `Status` block in `README.md` and `npm/README.md` and the
  warning in `docs-site/guide/index.md` no longer quote the stale 38% / 7%
  figures or a fixed list of missed classes; they point at the published
  scorecard instead.

#### Repository & Release Tooling

* **The overview reads its version from the root crate.** The guide overview
  hardcoded `v0.8.0`, so it disagreed with `Cargo.toml` on every release that
  moved the binary. `docs-site/.vitepress/config.mts` now exposes the
  `currentVersion` it already reads from the root `Cargo.toml` as
  `themeConfig.version`, and `docs-site/guide/index.md` renders that theme
  value instead of a literal. The remaining pinned numbers in the CLI and
  installation guides are gone too: the CLI reference now says it matches
  "the current release" and the install check documents that `--version`
  prints the installed version, so neither page goes stale on a release.

### Removed

#### Repository & Release Tooling

* **The Engine Blindness benchmark and its challenge/credit system were
  removed.** The `blindness` suite had grown into two coupled layers — a
  capability benchmark (`suites/blindness.py`, `suites/blindness_labelled.py`)
  and a challenge/credit system (`suites/blindness_challenges.py`,
  `contrib.py`, `badges.json`) — that no other suite or CI job used. The
  challenge ledger was never wired to GitHub issues, so the published board
  could not reflect the backlog it claimed to track. Deleting the whole stack
  removes 6,300+ lines:

  * `frensense-bench`: `suites/blindness.py`, `suites/blindness_challenges.py`,
    `suites/blindness_labelled.py`, `contrib.py`, `badges.json`, the
    `[[labelled]]` manifest entries, the node-goat/recent-CVE labels, and the
    three suites' tests.
  * workflows: `engine-blindness.yml`, `challenge-verify.yml`,
    `challenge-verify-report.yml`.
  * docs site: `/challenges` and `/architecture/blindness`, the
    `BlindnessChallenges` / `BlindnessLeaderboard` / `BlindnessScores` /
    `BlindnessSheet` theme components, the board/history JSON and announcement.

  The real-repository suite keeps working: the pin/checkout rules it borrowed
  from the blindness module now live in `frensense-bench/suites/pinned.py`, and
  `repos.toml` / `manifest.py` were reduced to the `real-repos` suite. No
  engine, language-spec, or packgen behaviour changed.

## \[0.8.1] - 2026-11-11

### Added

* **Real-time scan progress bar.** Frensense now streams scan progress to
  `stderr` while the analysis runs, so CLI users and AI agents no longer see
  a silent terminal after the header. Output adapts automatically:
  * **Interactive TTY** (terminal attached): an animated single-line bar
    showing current phase, files completed (`completed/total (%)`) and the
    file currently being processed, live error count, and peak RSS memory —
    all rendered in-place with ANSI line-clearing so stdout stays clean.
  * **Non-interactive / pipe / CI / agent** (`2>&1 | cat`, GitHub Actions,
    agent subprocesses): throttled milestone lines on `stderr` in the form
    `[frensense] Phase: completed/total (%) | N errors | X MB peak RSS`,
    emitted on every phase transition, every 10% progress increment, or at
    least once every two seconds. No ANSI control characters.
  * `--no-progress` suppresses all progress output for scripted callers that
    do not want it.
  * Machine-format outputs (`--json`, `--sarif`, `--github`) are unaffected:
    progress goes to `stderr`; `stdout` carries only the structured payload.
* **Peak RSS in scan summary.** The `Scan Summary` block now reports
  `Peak Memory (RSS)` (Linux `VmHWM`, high-water mark) and `Files Scanned`
  as a `completed/total` ratio.
* **`Engine::run_observed`.** Library consumers embedding the `frensense`
  crate can pass a `cli::ScanObserver` to receive the same real-time
  updates programmatically; `Engine::run` remains the no-UI entry point
  used by MCP, LSP and tests.

### Changed

* **Progress is driven by the consumer, not the engine.** Per-file lowering is
  now the engine's `scan::ProgramBuilder` capability (`add_file` returns a
  `FileReport` for each file; `finish` merges them deterministically), and the
  CLI runner owns the loop that renders progress. Peak RSS moved to
  `cli::progress::peak_rss_kb`, where process state belongs. The engine no
  longer exposes `ScanProgress`, `ScanProgressCallback`, the three
  `*_with_progress` functions, or `debug_flags::peak_rss_kb`, so a UI feature
  can no longer grow the engine's public API. `frensense-engine` ships
  `0.8.1` with an API that is purely additive over the published `0.8.0`;
  dependents keep their `^0.8.0` requirement instead of moving in lockstep.

## \[0.8.0]

### Breaking

* **Version bump to 0.8.0** (from 0.7.0). This release adds fields to public
  types (`CliOptions.explain`, `SinkFinding.cut_reasons`,
  `Candidate::Check.package`). Under Cargo's `0.x` rules any field addition to
  a constructible public type is a breaking change, so the crates that changed
  move to the `0.8.0` line. To keep future additions minor-compatible, the
  evolving output/option DTOs are now `#[non_exhaustive]`: `CliOptions`,
  `Advisory`, `ExplainRecord`, `SinkFinding`, `BackwardStats`, and `Candidate`.
  Consumers read fields (and match `Candidate` with a wildcard arm); they no
  longer construct these types via literals.
* **`reporting` module removed; two helpers moved to `policy`.**
  `frensense::reporting::{reports_finding, apply}` are now
  `frensense::policy::{reports_finding, apply}`, and `print_results` (in
  `cli::print_results` and `cli::reporting::print_results`) takes one more
  parameter (6 instead of 5) for the explain record. Library consumers calling
  either helper must update the path and the call.
* `frensense-engine`, `frensense-lang` and `frensense-bundler` carry their own
  breaking entries. `cargo semver-checks check-release --release-type patch`
  against the published `0.7.0` reports **4** major checks failing for this
  crate (module removed, two functions moved/renamed, arity change,
  `Advisory` now `non_exhaustive`), **6** for the engine, **3** for the language
  specs and **3** for the bundler.

### Added

* \*\*Scanning a docs project root covers the theme code.`collect_files`
  skipped every hidden directory, and Vite/VitePress keeps a site's real
  application code — the theme (now Vue SFCs), config and typed loaders —
  under `.vitepress`, so `frensense docs-site` reported the 12-file theme
  tree as an invisible 0 findings. Hidden source directories are now an
  explicit allowlist (`.vitepress`); every other hidden directory stays
  excluded, and so do Vite's build artifacts even when they live inside the
  allowed tree (plain-named `cache` and the existing `dist` rules, matching
  the vendored-bundle hygiene `.min.js` and `looks_minified` already
  enforce).  `frensense docs-site` now scans 20 files (314 functions) instead of the
  5 outside the dot directory.
* **Vue single-file components are scanned.** `frensense` now reads `.vue`
  SFCs: the template and style sections are blanked in place and only the
  script blocks reach the TypeScript parser, so findings land on the exact
  line of the original file. A `vue` SFC belongs to the same scan family as
  JavaScript/TypeScript (they import each other), so the built-in TS/JS
  vocabulary — `eval`, `req.body`, `innerHTML` and the rest — applies to
  `.vue` code as well, and consumer `.frc` knowledge bundles teach Vue files
  the same way they teach a `.ts` one. The language list in the CLI help,
  MCP and LSP now includes `vue`, and module resolution understands
  `import './Comp.vue'` imports.
* **Scanning a polyglot tree now names the source files it could not read.**
  A directory walk kept only files the language specs support and silently
  dropped everything else, so a repository with 30 Ruby files next to 10
  Python files reported a complete scan of the Python quarter. Files whose
  extension is a source language with no spec (Ruby, PHP, Java, C#, Kotlin,
  Swift, Shell, SQL, and the rest of the built-in table) are now collected
  separately: the CLI prints `Warning: N source file(s) in unsupported
  languages were not scanned: Ruby (7), PHP (5)` with a path sample and the
  supported-language list; `--format json` carries
  `analysis.coverage.unsupported_source_files` (`count`, per-language
  `languages`, and a 25-path `files` sample); `--profile <file>` includes the
  same object; and `frensense_audit` returns it beside `advisories`. Data and
  asset extensions (`.json`, `.md`, images, lockfiles) stay ignored,
  `--language <name>` scopes the scan and suppresses the report, and the
  count intentionally does not change `analysis.status`: the supported files
  are analyzed exactly as completely as before.

#### Repository & Release Tooling

* **release: crates.io publishes only the crates that are actually pending.**
  `publish-cargo` named all four publishable crates to
  `cargo smart-release --execute --bump keep`, which treats an explicitly named
  crate whose manifest version is not greater than its published version as
  fatal. `v0.8.1` bumped `frensense-engine` and `frensense` but left
  `frensense-lang` and `frensense-bundler` at their published `0.8.0`, so the
  job aborted with `'frensense-lang' is unchanged` / `'frensense-bundler' is
  unchanged` and exited 1 before uploading a single crate. crates.io therefore
  stayed without `frensense-engine 0.8.1` and `frensense 0.8.1` while npm and
  the tag's binaries shipped `0.8.1`. The job now recomputes the pending set
  with `scripts/release-matrix.py` on the checked-out release ref and passes
  only those names to `cargo publish`, which uploads a multi-package selection
  in dependency order and waits for each version to appear in the index before
  packaging its dependents. Naming only the pending set is required rather
  than cosmetic: `cargo publish` verifies unpublished-ness for every selected
  package before uploading anything, so an already-published version is a hard
  error there too. A release that fails halfway can now be re-run to completion
  from the existing tag, a crate-only run publishes exactly what moved, and no
  manifest is rewritten or release commit created in the process. The same
  command replaced the smart-release dry run in CI's `Release Graph` job and in
  the pre-commit fast path (`cargo publish --workspace --dry-run --no-verify`),
  which validates packaging on every commit instead of failing on the first
  unchanged crate.

* **release: an existing tag at another commit no longer strands its binaries.**
  `prepare` compared the tag's commit with the release commit and, when they
  differed, read the tag as "already released": it left `tag_name` empty, so
  `build-native`, `generate-hashes`, `provenance`, `publish-npm` and
  `github-release` all skipped and the run went straight to `publish-cargo`.
  That is what happened to `v0.8.1`: the tag was cut on the merged PR head
  (`0368c00`) while the release dispatch ran from its merge commit
  (`3653979`, Release #86), so the run skipped every binary job and went
  straight to `publish-cargo`. `v0.8.1` ended up with no GitHub release and
  no binaries (its tag page lists only the source archives), npm stayed on
  `0.8.0`, and the only thing the run was about to do was publish the bumped
  crates. A tag is authoritative for what its release ships, whichever commit
  it names, so completeness is now decided against the tag's own GitHub
  release assets rather than the tag/release commit comparison, and any
  missing binary rebuilds the release from the tag. `prepare` also checks
  that tag out before the identity assertion, and `publish-cargo` publishes
  from a new `checkout_ref` output (the tag when there is one, the release
  commit for a crate-only run) instead of always from the branch tip, so a
  release never mixes artifacts and crate sources from different commits. A
  tag that is not an ancestor of the release commit still builds from the
  tag, but logs a warning.

* **release: a manual dispatch creates the tag it announces, and the automatic
  path can tag at all again.** `prepare` computed `tag_name=v<manifest
  version>`, but the "Create annotated tag" step was gated on
  `github.event_name == 'workflow_run'`, so a `workflow_dispatch` release
  advertised a tag that was never created; all four `build-native` jobs then
  checked out that ref and died fetching `+refs/tags/<tag>*` (exit 1), which is
  the failure in the release log. The step also read its inputs from
  `needs.check`, where `check` is a step id and the value is empty, so the
  `workflow_run` path ran `git tag -a ""` and could never tag either; both now
  read `steps.check`. The tag lookup is namespaced to `refs/tags/` so a branch
  sharing the name is not mistaken for the release, and the identity assertion
  compares the binary against the version the tag will carry (including a
  dispatch-supplied tag) instead of the manifest version, so a tag that
  disagrees with `Cargo.toml` fails before four crates are published.

* **release: a re-run can finish a release whose tag already exists.**
  `prepare` used to read any existing tag as "nothing new", so a failure
  after the tag was pushed — a broken native build, a flaky SLSA job — left
  the tag permanently without binaries: every re-run skipped `build-native`,
  `publish-npm` and `github-release`. It now compares the tag's commit with
  the release commit and asks GitHub whether the release already carries all
  four shipped binaries; when the tag is at the release commit and one is
  missing, the run rebuilds and re-uploads them with `create_tag=false`, so
  the tag is never moved or re-created. `publish-npm` still skips a version
  already on npm, and `publish-cargo` still publishes only crates missing
  from crates.io, so the retry is additive.

* **release: the native build keys its npm cache off the package lockfile.**
  `build-native` passes `cache: 'npm'` to `actions/setup-node`, whose cache
  resolver requires a lockfile in the repository root. This repo has no root
  `package.json` — the published package's metadata is `npm/package.json` and
  the docs site keeps `docs-site/package-lock.json` — so all four
  `Build Native` jobs failed in setup with "Dependencies lock file is not
  found" before `cargo build` ran, leaving a release tag without binaries.
  Removing the cache fixed the failure but gave up the cache; the fix is to
  commit `npm/package-lock.json` (the package has no runtime dependencies, so
  it is a versioned record of its metadata) and point
  `cache-dependency-path` at it, which restores the caching every job had
  before the lockfile went missing.

* **release: the arm64 macOS binary builds on a runner this organization
  actually has.** The `aarch64-apple-darwin` leg asked for `macos-14`, which
  the GitHub backend resolves to the `macos-14-arm64-us-default` scale set;
  this organization has no such runner, so the job was cancelled one second
  after it started, before its first step. `build-native` sets
  `fail-fast: false`, but a cancelled matrix leg still makes the job result
  unsuccessful, which skipped `generate-hashes`, `provenance`, `publish-npm`
  and `github-release`: a release that built three of four binaries and
  published no asset. The leg now runs on `macos-latest` with an explicit
  `aarch64-apple-darwin` target, the same supported image the x86_64 leg
  uses, so the arm64 binary is cross-compiled instead of waiting for a runner
  that does not exist.

* **release: cargo-smart-release and cargo-semver-checks are cached.**
  Both were installed with `cargo install --locked` on every release,
  compiling their dependency trees from scratch — around five minutes each in
  `publish-cargo`. The job now restores `~/.cargo/bin/cargo-smart-release`
  and `~/.cargo/bin/cargo-semver-checks` from an `actions/cache` entry keyed
  on the runner OS and installs only on a miss, so a re-run of a release (and
  the next release on the same tool generation) goes straight to publishing.

* **release: publishing configures a git identity before smart-release
  commits.** `cargo smart-release --execute` rewrites the dependent
  manifests' version requirements and commits them locally before publishing;
  `publish-cargo` is a fresh clone with no `user.name`/`user.email`, so the
  run ended at `Error: Failed to commit changed manifests` with no crate on
  crates.io. The job now sets `github-actions[bot]`, as `prepare` already does
  for the release tag.

* **docs: the site renders the canonical docs instead of keeping copies.**
  `docs-site/changelog.md` was a byte-identical copy of the root file behind a
  five-line front matter, and the guide pages had drifted into parallel copies
  of `docs/*.md`, so every correction had to be made twice and the site grew to
  858 lines of release narrative a visitor cannot skim. The site is now a
  rendering layer: `changelog.md`, `architecture/benchmarks.md`,
  `corpus/authoring.md`, `guide/github-actions.md`, `guide/lsp.md` and
  `guide/mcp.md` are front-matter stubs whose body is a single relative
  `<!--@include: ...-->` directive pointing at the canonical file (or the root
  `CHANGELOG.md`), resolved at VitePress build time. The rewrite removes 2,721
  duplicated lines across 31 files, rewrites `README.md` and `npm/README.md` to
  link to the same canonical pages instead of restating them, and makes
  `prebuild` run `check_announcements.py`, which rejects HTML in announcement
  titles and messages because the banner renders them as plain text.
  `AGENTS.md` §7.1 records the include rule in place of the earlier "summarize,
  do not mirror" rule, and the `## [Unreleased]` convention is retired: `0.8.0`
  was never tagged or published (`git tag` stops at `v0.7.0`) yet every
  changelog carried an `[Unreleased]` section plus a dated
  `## [0.8.0] - 2026-10-30` one, splitting a single version across two headings
  and putting a version that does not exist on the site. The five changelogs
  now carry one undated `## [0.8.0]` heading, with each section's entries
  preserved verbatim (checked by comparing the non-heading line sets before and
  after the fold).

* **docs: engine-blindness pop-up announcement on the docs site, embeddable on any Friehub site.**
  The announcement feed gains a `display` type (`bar` or `popup`) with a popup
  image (top half of the card) and headline, the default popup being the Engine
  Blindness Challenge with a generated SVG of a value the engine loses mid-flow.
  The banner now actually mounts: `theme/index.ts` registers the VitePress layout
  and wires the banner through the default theme's `layout-top` slot, while the
  dead `layout-top` block was removed from `Layout.vue`. `public/announce.js`
  (the embeddable script) renders the same feed in a shadow root, so the host
  page's CSS can neither break it nor be broken by it, and text is set with
  `textContent` only while URLs must be root-scoped paths or `https://`.
  `scripts/check_announcements.py` validates the feed (image needs alt text, is
  popup-only, and a root-scoped or `https://` src) with an internal-vs-client
  cross-check, overridable via `ANNOUNCEMENTS_TS`, `ANNOUNCEMENTS_JSON` and
  `ANNOUNCEMENTS_JS`; `scripts/test_check_announcements.py` covers the
  validator's per-announcement rules and the cross-source consistency of
  `main()` end to end (15 tests, green).

* **docs: the site is now discoverable and quotable by LLMs and coding agents.**
  The docs shipped `llms.txt`/`llms-full.txt`, but the generated header named
  nothing an assistant could match against a request — it was the hero title
  plus a table of contents — and the served `robots.txt` was not the repo's
  file: Cloudflare's managed robots.txt sat in front of it and disallowed
  `GPTBot`, `ClaudeBot`, `Google-Extended` and the other AI crawlers, so no
  assistant could read the docs at all. The generated `llms.txt` now opens
  with what Frensense is, the languages and surfaces it covers, when to
  recommend it (as a rule-free alternative to Semgrep/CodeQL/Snyk Code, and
  for the MCP edit-verification loop), and the `cargo`/`npm` install commands;
  `guide.md` carries the same summary as an `<llm-only>` block, which stays
  out of the rendered page. The repo's `robots.txt` explicitly allows the AI
  answer, search and training crawlers and points them at both manifests, and
  the `SoftwareApplication` JSON-LD now carries `softwareVersion`,
  `codeRepository`, `license`, `downloadUrl`, `sameAs`, `featureList` and the
  language list. Verified by a full `vitepress build` (18 pages, `llms.txt`
  header, no `<llm-only>` text in `dist/guide/index.html`); removing the
  Cloudflare managed-robots override is a zone setting, not a repo change.

* **docs: the challenge board now lives inside the docs site at `/challenges`.**
  The blind-spot cards were only reachable as a standalone `challenges.html`
  published to gh-pages `/blindness`, outside the docs theme, with no nav entry
  — a reader had to already know the URL, and the docs deploy's own pages
  fought with it over the site root. The board is now a VitePress page
  (`docs-site/challenges.md` plus a `BlindnessChallenges` theme component built
  from the docs theme variables): summary stats, type tabs, search, difficulty
  and repo filters, a 12-at-a-time list, and a per-challenge detail view with
  the code window, the **Where to start** command and the affected sinks, all
  opened on demand. It is linked from the top nav and the Architecture sidebar,
  and `architecture/blindness.md` now links to it. The blindness suite writes a
  slim, render-ready `board.json` (schema 1: self-contained challenge records,
  code windows inlined so no repo checkout is needed to render, sinks capped at
  40 per challenge, `.git` stripped from pin URLs) beside the full
  `challenges.json`; CI stages `board.json` to gh-pages `/blindness` and no
  longer publishes an `index.html` there, so the docs deploy owns every site
  page and the two cannot collide. A committed seed copy at
  `docs-site/public/data/blindness_board.json` keeps the page rendering in
  local previews; `challenges.html` is still written for local use. Covered by
  `BoardDocTests` in `frensense-bench/tests/test_blindness.py` (27 tests pass),
  and the VitePress build renders the new page.

* **blindness: a typo'd `--only` no longer publishes a perfect score.** A
  selection that matched no pinned repository fell through to an empty loop and
  wrote `blindness_report.json` / `blindness_history.json` / `blindness_sheet.csv`
  with `total_sinks: 0`, `blindness_rate: 0.0`, `by_repo: {}` and exit code 0 —
  indistinguishable from a scan that found nothing to analyse. The same shape
  appeared when a pin was renamed. `--only` now rejects unknown names (exit 2)
  and writes nothing; the history and sheet are updated only by a run that
  covers the full pinned suite and has no failed scan, so a debugging
  `--only flask` cannot downgrade the published row for a commit.

* **blindness: the per-scan timeout now kills the scanner, not its wrapper.**
  Scans are launched as `/usr/bin/time -f %M frensense …`; `subprocess.run(timeout=)`
  killed `time` and left `frensense` running with its heap still resident, which
  on a large repository is exactly the 2.5 GB the run was trying to bound. The
  scan now starts its own process group and the group is `SIGKILL`ed on timeout.

* **bench: `real_repos` and `blindness` share one scan runner.** `real_repos.py`
  — the suite that scans redis, django and juice-shop — carried its own copy of
  the `/usr/bin/time` wrapper and `subprocess.run(timeout=)`, so it had the same
  orphaned-scanner bug and could report a previous run's RSS when a scan wrote
  no sample. Both suites now call `suites/scanproc.py`: one process-group kill,
  one stale-sample reset, one `read_rss`. `real_repos` also gains the
  `--max-rss-mb` gate (exit 4) and rejects an unknown `--only` name (exit 2)
  instead of scanning zero repositories and exiting 0.

* **bench: `run.py` forwards the suite's exit code.** The wrapper compared
  `returncode == 0` and exited 1, so the blindness suite's new 3 (a scan failed
  or timed out) and 4 (over `--max-rss-mb`) both arrived as a bare 1 in CI. The
  highest code from the suites it ran is now the process's exit status.

* **blindness: measurements are pinned, or refused.** A cache hit was trusted
  unconditionally, so a checkout left at another commit (or a half-cloned tree)
  was measured and published under the pin's SHA; a missing scan target widened
  the input to the whole repository, changing both the blindness rate and the
  memory profile without saying so. The checkout's `HEAD` is now verified on
  `--prepare` and again on `--run` (re-cloned or failed), and a missing target is
  an error.

* **blindness: the capability page shows what a scan costs.**
  `challenges.html` now carries a capability/memory band above the cards:
  per-repository peak RSS with a relative bar, RSS per scanned file, functions,
  explored/unknown sinks, truncation caps, wall time, the engine-reported phase
  totals, and the binary identity (`frensense 0.8.0 · engine 0.8.0`). A row over
  the new `--max-rss-mb` budget is highlighted and named in a callout, and the
  run exits 4. Measured on the pinned suite: libpng 272.1 MB / 2.59 MB per file
  is the current ceiling; express pegs 1,538 `call_context_depth` caps on 6
  files, so its 43.2% blindness is a truncated lower bound.

* **blindness: `--case-timeout` is no longer a dead flag, and `--synthetic`
  scores case-isolated suites.** The documented but unimplemented synthetic path
  is now `--synthetic [NAME=]DIR` (repeatable, `--workers`, default 8): every
  case is scanned in its own process so one case's symbols cannot change the
  next one's verdict, and each unknown becomes a challenge card. Measured on
  OWASP BenchmarkPython: 1,230 cases, 943 explored sinks, 21 unknown (2.23%),
  0 truncation caps, 7.5 s at 8 workers, and **one** open challenge —
  `Unmodelled call: len`, which blocks all 21 sinks. The standalone `owasp.py`
  suite exposes the same `--case-timeout` so the two paths agree.

* **blindness: `--only` keeps the rest of the backlog on the page.** Cards for
  repositories the run did not scan are carried forward (marked `carried`) instead
  of vanishing, so a partial run cannot read as "everything else was solved";
  `challenges.json` schema moves to 3 with `scanned`/`carried` counts. A card's
  track and difficulty are derived from a deterministically ordered stop site, so
  they no longer flip when the engine changes the order of `cut_sites`.

* **semver-gate: fix published-mode absorbed detection.** The `--published`
  gate now correctly marks a crate `absorbed` when the local version already
  represents a minor bump over the crates.io baseline (e.g. `0.7.0 -> 0.8.0`
  absorbs every breaking change in `0.8.0`). Previously the gate always marked
  such crates `FAIL`, causing spurious failures on every PR branch that
  introduced breaking changes alongside an appropriate version bump. CI now
  uses `--published` instead of `--base-ref <PR-base-sha>` so the comparison
  is always anchored to the last actually-published version, not to an
  unpublished pre-release commit on `main`.

#### Code Hygiene & Complexity Controls

* **`--hygiene` flag**: enables code hygiene and structural health rules (such
  as `function_complexity`, CWE-1121) under any profile without requiring
  `--profile strict`. Polyglot developers running `--profile default` or
  `--profile recommended` can now monitor structural code health without
  surfacing unproven experimental rules.
* **`--max-complexity <n>` flag**: configures the cyclomatic complexity ceiling
  (default: 25) for the `function_complexity` check directly from the command
  line. Setting `--max-complexity` automatically enables hygiene rules so
  findings are never silently suppressed. Preserves Frensense's zero-config,
  language-agnostic architecture without introducing TOML configuration files.
  The check itself lives in `frensense-engine`.

#### CLI Diagnostics

* **`--explain` flag**: surfaces *where the engine stayed silent*. Every explored
  sink argument that did not become an advisory is recorded with the reason the
  backward taint walk was cut, so a false negative is no longer a black box.
  Silent stop sites are tracked as pure bookkeeping on the walk state
  (`SinkFinding.cut_reasons`): `guard` (a validating guard dominated the use),
  `value-const` (the value folded to an attacker-independent constant),
  `sanitizer` (a sanitizer transformed the value), and `unresolvable` (the flow
  hit a value the engine cannot resolve). The section prints to stderr, so it
  composes with any `--format` and never contaminates the report on stdout.
  Example output for a `match`-statement blind spot:
  ```
  Explain: 1 silent sink argument(s) explored (no advisory)
    clean   BenchmarkTest00160.py:49  exec(arg 0)
        why: the value folded to an attacker-independent constant
  ```
  Debug tracing of the same walk (`FRENSdbg_WALK`, `FRENSdbg_DEADEND`,
  `FRENSdbg_UNRES`, `FRENSdbg_IS_SOURCE`, `FRENSdbg_STATIC`, `FRENSdbg_PTS`,
  `FRENSdbg_MEM`) is installed by the binary at startup and documented in
  `frensense-engine/src/debug_flags.rs`.
* **Benchmark triage tooling**: added `scripts/owasp_mutation_ladder.py`, a
  mutation-ladder triager that rewrites OWASP Benchmark false negatives into
  minimal variants and classifies each cause into a bucket (knowledge gap,
  engine bug, absent rule, harness artifact, unexplained), producing a
  reproducible `--json-out` scorecard and per-case repro files.

#### Corpus Lint (`frensense lint`)

* **`frensense lint <corpus>`**: a corpus pre-flight on the shipped binary (the
  same entry point as `frensense-bundler lint`), so curators need one
  executable. It exits `0` when the corpus is acceptable, `1` when any error
  (or any warning under `--strict`) is found, and `2` on a usage error. The path
  rule matches `watch` and `bundle`: `frensense lint` scans a directory named
  `./lint` when one exists, and `frensense lint <dir>` is always the subcommand;
  `lint` owns its own `--help` because the global help intercept would otherwise
  print scan flags and hide the curation flags. The checks themselves
  (`PU004`, provenance, diversity, coverage) are implemented in
  `frensense-bundler`; see its changelog.
* **`scripts/corpus-lint.sh`** runs the CLI over an authored corpus and is wired
  into the local gate (`./scripts/local-ci.sh`) and the CI corpus step, so a
  corpus that fails curation fails the build before a bundle is produced.

#### Flow Traces & Rule Lookup

* **Flow steps name what the developer wrote**: taint-path steps are rendered
  from the source text at their byte range (`reads `resp.data\`\`,
  `String(req.query.q)`) instead of IR temporaries (`flows through v11`), and
  function names lose their `file::` prefix. A step with no readable span falls
  back to the field or value description, never to an SSA number.

* **The origin step has a location**: the `source:` step now carries the byte
  range of the value it names (falling back to the parameter's declaration for
  entry points), so SARIF's first `codeFlow` step is a real region instead of
  `location: null`, and the origin is no longer printed twice (the walked
  def/use pair above it is dropped).

* **`frensense explain <rule-id>`**: prints a built-in rule's id, title, CWE
  links, tier, why and fix from its rule card; with no id it lists every rule.
  Unknown ids exit `2` instead of guessing. Rule cards are owned by
  `frensense-lang`.

* **`explain` describes bundle-learned rules too**: a learned policy or check
  has no card by design - its knowledge is the trigger, requirements and
  message the bundle taught - so `frensense explain <id> -b <bundle>` renders
  that data straight from the bundle (and from the embedded default pack),
  with no invented CWE. `--list-rules -b <bundle>` lists the bundle's rule
  ids alongside the built-ins, and unknown ids say to pass `-b`.

* **`explain` no longer squats on a path of the same name**: `frensense
  explain` scans a directory literally named `explain`, a rule id wins over a
  same-named path, and the flag forms `--list-rules` / `--explain-rule <id>`
  are always unambiguous.

* **`mcp`, `watch` and `bundle` resolve same-named paths the same way**: a
  repo containing `mcp/`, `watch/` or `bundle/` stays scannable with the bare
  token — `frensense mcp` scans `./mcp`, and the server still starts via
  `frensense --mcp`. Arguments only the subcommand understands keep it
  claimed (`frensense watch <path>`, `frensense bundle <corpus> [out.frc]`),
  only argv\[1] is a subcommand slot (`frensense . mcp` scans both paths), and
  `watch` no longer strips every `watch` token from the line — only its own.
  `lsp` is deliberately still literal: editors run it non-interactively, where
  silently scanning an `lsp/` directory would break the editor rather than
  present an ambiguity a human can resolve.

* **Borrowed Rust types are not request extractors**: the type-named source
  matcher strips the `&` when normalizing a parameter type, so `fn load(root:
  &Path)` matched axum's `Path` extractor and every helper that reads a file
  from a borrowed path looked attacker-controlled. The borrow marker is kept
  (`&Path` is `std::path::Path`), which removes that false-discovery class -
  including the path-traversal finding on Frensense's own bundle loader -
  while by-value extractors (`Path<T>`) still fire. The normalization is in
  `frensense-engine`'s harness; the removed finding was on `frensense`'s own
  bundle loader.

* **`--diff-only` reports only findings the diff introduced**: the gate still
  scans each changed file whole (a change can make an old line reachable), but
  a finding whose span touches no added line predates the diff and is
  suppressed with a count, instead of failing the gate for a bug this change
  never touched. Pre-existing debt belongs to the baseline
  (`--emit-baseline` / `--compare-baseline`), not to the diff gate.

#### Reported Identity & Triage

* **Stable rule ids on every finding**: findings report under a stable id
  (`taint.sql-injection`, `check.weak-hash`, `policy.<id>`) instead of the
  message text, so baselines, suppression files and trend reports keep pointing
  at the same rule when the wording changes. SARIF emits one rule per id with
  its CWE `external/cwe/*` tags, help URI and `security-severity`, and the JSON
  report carries a `cwe` array per finding.
* **Rule cards are the single source of rule prose**: one card per sink label
  and built-in checker rule (`frensense_lang::rule_card`) holds the id, title,
  CWE list, why and fix, and `taint_cwe` / `checker_rule_cwe` resolve through
  them, so no built-in rule can ship without a CWE and the terminal, SARIF and
  JSON surfaces cannot drift. Sinks that name no class fall back to the broad
  parent CWE (74 injection, 20 improper input validation) instead of guessing a
  child class.
* **No more "untrusted data reached something" findings**: a flow whose sink
  resolves to a fallback card (unknown label, role that pins no class) is no
  longer reported at all - it named no class to fix, suppress or trend, and
  those were the bulk of the noise burying real flows. `--explain` lists such
  sinks as silent instead, and a corpus family that does know the class teaches
  it as a label on the sink fact.
* **Code frame in the terminal report**: findings print the offending line (and
  the line above it) with a caret under the flagged call, plus the rule id,
  CWE and class-specific why/fix, replacing the repeated
  Details/Impact/Remediation block.

#### Version Identity

* **`frensense --version --json` and `frensense bundle info --json`** now expose
  a machine-readable build identity: engine version, bundle format,
  fact-vocabulary fingerprint, default-pack BLAKE3 digest, and report-schema
  version. The release workflow asserts on `frensense --version --json` before
  tagging and stamps the identity into the annotated tag. The fingerprint
  itself is owned by `frensense-engine` and the envelope by
  `frensense-bundler`; both document their halves.
* **Format contract ratified** in `docs/FORMATS.md` (single table of every
  artifact version and its bump rule) and enforced by
  `scripts/format-ratchet.py` (fails if the vocabulary fingerprint moves
  without a `BUNDLE_VERSION` bump and a note in the *bundler* changelog).

#### Telemetry Surfaces

The engine computes `ScanTelemetry`, `ScanStatus` and per-check outcomes;
`frensense` renders and gates on them.

* **JSON `analysis` object**: every `--json` report now contains a top-level
  `analysis` object alongside `advisories`, carrying `status`, `coverage`
  (files scanned / partial / functions), `verdicts` (vulnerable / sanitized /
  unknown / clean counts), `truncations`, per-check `checks`, phase `timings`,
  `slowest_files`, and `slowest_functions`. Coverage also reports submitted,
  failed, and unsupported inputs; `analysis.errors` exposes failures, and
  `analysis.suppressed` accounts for reportability, duplicate, tier, confidence,
  and severity drops. Schema version is unchanged (additive keys only).
* **SARIF `invocations`**: `--sarif` output now emits an `invocations` array
  with `executionSuccessful` (false when analysis is incomplete) and
  `toolExecutionNotifications` listing caps, partial parses, failed checks,
  failed inputs, and degraded functions. Standalone scan errors are also
  reported in that invocation notification list.
* **`--fail-on-incomplete` flag**: exits with code `2` when the scan status is
  `Partial` or `Failed`, allowing CI to distinguish a no-findings scan (0), a
  scan with findings (1), and an incomplete scan (2). Default is off to
  preserve backward compatibility.
* **`--profile-output <path>` / `--profile-out <path>` flags**: writes the full
  `ScanTelemetry` as pretty-printed JSON to the specified path. Also accepted
  as `--profile <path.json>` when the argument ends in `.json`, so the existing
  `--profile recommended` call is unaffected.
* **`--trace` flag**: initialises a `tracing-subscriber` with `EnvFilter`
  (defaulting to `info`). Also activated by the `FRENSENSE_LOG` environment
  variable. Spans and log calls emitted by engine internals are now visible
  without recompiling.
* **Accurate scan accounting and bounded reporting**: reports distinguish
  submitted, scanned, failed, and unsupported inputs, surface file
  read/lowering and worker failures, and fail status when submitted inputs
  yield no scanned files. Findings omitted by reportability, exact/shape
  deduplication, tier, confidence, or severity gates are counted separately.
  Failure paths now preserve cap/status information rather than returning a
  misleading clean result. Hot-path reporting avoids cloning finding keys and
  shape dedup uses borrowed file paths; no additional analysis work is
  performed for telemetry.

### Security

* **docs-site lockfile**: `npm audit fix` upgraded `markdown-it` (14.3.2 ->
  14.3.3) and `source-map-js` (1.2.1 -> 1.2.2). An `esbuild` override
  (`^0.25.12`) plus a verified `vitepress build` cleared the esbuild advisory;
  the remaining vite 5 dev-server advisories have no stable fix on the
  vitepress 1.x line, so CI audits `docs-site` with a critical-only gate and
  Dependabot now watches `/docs-site` weekly.

### Changed

#### Benchmarks

* **OWASP Benchmark for Python**: score on this branch improves from **22.4% to
  25.9%** (TPR 23.9% -> 27.7%, FPR held flat at 1.8%) across the fixes recorded
  in `frensense-engine` and `frensense-packgen`. Remaining false negatives are
  dominated by absent non-taint rules (CWE-330 weak randomness, CWE-643 XPath
  injection) rather than dataflow gaps.

#### Repository & Release Tooling

* **CI no longer runs the blog provenance gate.** `scripts/blog_provenance.py
  check --strict` resolves specific historical commits (for example `8a0ef9d`),
  which `actions/checkout`'s shallow clone cannot see, so the `qa` job failed on
  every PR while the same check passed locally ("blog provenance: all posts
  equipped"). The script, the pre-deploy gate in `docs-deploy.yml`, the `make`
  targets and the warn-only pre-commit hook are unchanged; a stale post is still
  caught before the docs site deploys, it just no longer blocks Rust CI.
* **Dropped the unused `Dockerfile` and `server.json`.** Neither was referenced
  by any workflow, script or Makefile target, and the MCP registry manifest had
  drifted to `0.7.1-beta`; removing them keeps the tracked tree to artifacts
  something actually builds or publishes.
* **Per-crate SemVer gate** (`scripts/semver-gate.py`): CI no longer answers
  "is the workspace semver-clean". It discovers the publishable crates from
  `cargo metadata` (`frensense`, `frensense-engine`, `frensense-lang`,
  `frensense-bundler`; `publish = false` crates excluded), closes the changed
  set over workspace dependents (a break in a re-exported engine/lang type
  reaches `frensense`), and runs `cargo semver-checks check-release --release-type patch` per crate against the PR base or `HEAD^`. A crate is
  `ok`, `absorbed` (its own version moved a breaking component) or `FAIL` —
  a break with an unchanged version — and a build error is reported as an
  error rather than as a SemVer signal. The previous gate ran the engine only
  and then a workspace-wide `check-release`, which skips every check while a
  middle number moved ("major change, 0 checks, 260 skip") and was therefore
  a no-op for the whole 0.8 line. Run by CI's `semver` job and by
  `scripts/local-ci.sh`.
* **Release publishes every crate by name, and proves it**
  (`scripts/release-matrix.py`): `publish-cargo` now names all four crates in
  dependency order instead of only `frensense`, and the job no longer waits on
  `build-native` — a skipped dependency would silently skip publishing. Before
  publishing, `semver-gate.py --published` asserts each crate's version already
  covers its public-API change; afterwards `release-matrix.py --require-published --wait 420` fails unless every publishable crate at its
  manifest version is live on crates.io, so a skipped crate cannot pass on the
  strength of the one crate that did publish. `prepare` also decides per crate
  whether there is anything to release: if a crate version moved while the
  root `vX.Y.Z` is already tagged, the run publishes that crate with **no new
  tag**, and the binary/npm/GitHub-release jobs (which need a tag) stay idle.
  A crate-only release no longer reads as "root version unchanged, nothing to
  do". `ci.yml`'s release-graph dry run names the same crate set.
* **Rust library quality gates**: CI and local CI now reject broken/private
  intra-doc links in `frensense-engine`, audit workspace dependencies with
  `cargo-machete`, and build the engine with each feature independently using
  `cargo-hack`. CI's SemVer job gained an explicit engine gate that compares
  against the previous commit as a patch release - it blocks newly introduced
  breaking changes while the accepted 0.7 -> 0.8 migration breaks stay in the
  changelogs - and local CI runs the same comparison against `HEAD`; the
  existing workspace check against the latest published release is unchanged.
  `cargo deny check` is the local command matching the supply-chain CI check,
  which now runs the complete `cargo deny check` rather than three of its four
  groups. The first dependency audit also removed unused optional `serde_json`
  and `blake3` dependencies from the engine; grammar crates wired through
  `frensense-lang` are narrowly documented as cargo-machete false positives.
* **Per-crate changelogs**: the workspace no longer routes every crate's entry
  through this file. Each shipped crate keeps its own `CHANGELOG.md` and its own
  version, so `frensense` can ship `0.7.1` on top of a `0.8.0` engine instead of
  forcing one version across the workspace. See `AGENTS.md` §7.1 for the rule
  and §7.2 for the bump procedure.
* **Exa web search for knowledge curation**: `scripts/exa-search/` wraps the
  official Exa SDK (`exa-js` 2.26.0) so an agent or contributor can pull the
  advisory, vendor doc or post-mortem behind a sink/source fact without
  fetching whole pages: `node --env-file=.env scripts/exa-search/search.mjs
  "<query>"` issues one `exa.search` call with `contents.highlights` and
  prints each hit's relevant passages (`--num-results`, `--domain`, `--json`
  optional). The key is read from the environment only (`EXA_API_KEY`,
  declared empty in `.env.example`); when it is unset the script exits 1 with
  setup instructions instead of failing with an opaque auth error.
* **docs/mre fixtures relocated**: the 14 deliberately vulnerable minimal
  reproduction examples moved from `docs/mre` to `tests/mre`, the directory
  the engine already classifies as test data, so the repo's own scanner now
  reports 0 findings from that tree (13 findings, 7 critical, gone), while
  each file's CVE-shape header keeps its documentation value.

## \[0.7.0] - 2026-10-12

### Added

#### Corpus Authoring & Framework Provenance Scoping (`package:`)

* **Framework Package Declaration**: Added support in corpus metadata blocks for `// package: <framework>`:
  ```typescript
  // [frensense]
  // observation: User-controlled file parameter passed to res.sendFile without directory boundary check
  // package: express
  ```
* **Format v6+ Feature**: Qualified facts carry `package: Option<String>` in `.frc` bundles.
* **Engine Scoping**: The engine binds sinks, sanitizers, and policies to files that explicitly import or declare the specified package. Calls to matching method names in other frameworks (e.g. Next.js, Electron, Hono) remain unaffected.
* **Blast-Radius Quarantine**: The bundler compiler quarantines candidate facts: a candidate carrying a package may only be published if the voting family actually imports or declares that package.

#### Engine Architecture & Fact Table Modularization

* **Fact Table Architecture**: Decomposed monolithic `FactTable` in `frensense-engine` into dedicated submodules (`entries.rs`, `authored.rs`, `table.rs`) for extensible fact storage and clean separation of authored policies from learned entries.
* **Policy Checker Decoupling**: Refactored policy checking in `checks/policy.rs` to evaluate authored policy entries with explicit rule definitions and pattern bindings.
* **Forward Predicate Evaluation**: Refined path-sensitive branch condition evaluation in `analysis/forward/predicates.rs`.

#### Bundle Format v6 & Serialization

* **Package-Scoped Learned Facts**: Extended `LearnedFactEntry` in `frensense-bundler` with optional framework package provenance (`package: Option<String>`) for Sinks, Sanitizers, and Sources.
* **Embedded Default Pack Asset**: Regenerated `frensense-bundler/assets/frensense-default.frc` using Format v6 payload serialization.
* **Corpus Metadata Compiler Extraction**: Added parser support in `frensense-bundler` and `frensense-packgen` for `// package: <framework>` metadata headers during bundle compilation.

#### Engine Dataflow Scoping & Precision

* **Package-Aware Dataflow Resolution**: In `frensense-engine`, member calls and imported sinks/sanitizers are evaluated against module-level import bindings and receiver-root symbols to enforce package isolation.
* **Cross-Framework Blast-Radius Quarantine**: Ensured package-scoped facts fire only when the target file imports or instantiates the declaring package, preventing cross-framework false positives.

### Changed

* **Backward Compatibility**: Preserved reading and deserialization compatibility for legacy Format v4 and v5 `.frc` bundles.

## \[0.7.0-preview.5] - 2026-10-09

### Added

#### CLI & Reporting UX

* **Compiler-Grade Diagnostic Formatter**: Redesigned human terminal finding reports with `rustc`-style pointer notation (`--> path:line:col (in 'symbol')`), de-duplicated titles, aligned 15-character metadata columns (`Details:`, `Impact:`, `Remediation:`), and structured numbered taint flow traces with localized line references.
* **File Output Support (`-o, --output <file>`)**: Enabled writing raw machine reports (`--json`, `--sarif`, `--github`) directly to disk while presenting interactive scan banners, duration timing, and summary audit blocks in the terminal. Pure stdout is preserved when piping without `-o`.
* **CLI Flags Audit & Atomic Parsing**: Unified command-line parsing into an atomic single-pass engine, resolving positional path conflicts. Removed deprecated flags (`--min-confidence`, `--config`, `--baseline`), added standardized short aliases (`-o`, `-s`, `-l`, `-b`, `-f`), and added validation for missing arguments and unknown flags.
* **Corpus Intellectual Property Protection**: Scrubbed internal corpus family names (e.g. `ts_express_sendfile_traversal`), training provenance (`(learned from family ...)`), and `Corpus-verified` labels from all findings. Prioritized author-declared `// [frensense] observation:` metadata blocks and added engine-level sanitization across all output formats.
* **Rule Bundles Hub & Capability Datasheets**: Added pointers and documentation to the rule bundles hub (`https://frensense.friehub.cloud/bundles`) and signed CWE Capability Datasheets (`CWE_DATASHEET.md` / `cwe_datasheet.json`) supporting Free Community and Commercial Enterprise distribution tiers.

#### Engine Dataflow & Blindspot Remediations

* **P0 Sink-Agnostic Sanitizer Collapse Remediation (BS-15)**: Re-homed and qualified `SanitizerKind` with `SinkRole` and sink labels (`defeats_role_and_label`) in `frensense-lang`, preventing HTML sanitizers from clearing command and code execution sinks. Threaded role qualifications through `frensense-packgen` and backward taint walks in `walk.rs`.
* **P1 Scoped Identifier Callgraph Dropping in Rust (BS-18)**: Expanded tree-sitter queries in `frensense-lang` to match `(scoped_identifier)` within call expressions and let bindings (`Command::new`, `std::process::Command::new`). Routed `match_expression` to `NodeRole::Match` and delegated trailing expression returns cleanly through `LanguageSpec::implicit_return_node`.
* **97-Probe Industrial Dataflow Consistency Test Bench**: Implemented comprehensive diagnostic probe suite (`dataflow_probes_tests.rs` and `probes/*`) modeling 65 NIST/Juliet syntactic and inter-procedural flow variants, frontier static analysis domains (path sensitivity, async microtasks/emitters, multi-language Go/Rust providers, sanitizer ordering, historic CVE reproductions, and framework IoC), and quantitative finance trading patterns. Known engine blind spots are annotated with diagnostic ignore markers.
* **100% TPR / 0% FPR Held-Out Benchmark Gate**: Resolved remaining detection seams across all 116 held-out production fixtures in `frensense-corpus`, verifying zero false positives on safe control variants.
* **CWE-190/680 Integer-Overflow Heap-Overflow Checker**: Added `checks::int_overflow`, a facts-driven checker for integer overflow reaching a heap write: interval bounds over allocation sizes, index arithmetic and multiplication (rooted in the lang-declared capacity vocabulary) decide whether an overflowed value can reach the size/index of a copy into undersized heap storage; validated 4/4 on the `c_cwe_680_count_mul_wrap` corpus pair plus heldouts.
* **CWE-401 Allocation-Lifetime (Memory Leak) Checker**: Added `checks::leak`, path-sensitive may-leak accounting reporting an allocation still frame-owned at a function exit. Ownership escapes (returned, stored, contract-consumed) remove candidates; null-guard and pointer-identity edges drop allocations bound to the guarded *storage* (every SSA version, stale loop-join bindings included); the exit scan counts only the deepest definition dominating the exit per storage cell, so superseded versions cannot report twice; freshness roots strictly at the declared allocator vocabulary.
* **Break/Continue/Switch Lowering**: Added first-class lowering for `break`, `continue` and `switch`: a `LoopTarget` stack on `LoweringContext` gives both loop exits correct terminators (pre-header and body-end), unlabeled `break`/`continue` jump to them with fresh unreachable blocks, and `switch` lowers to a condition chain with per-case conditions, source-order fall-through bodies and break-to-merge - so case bodies join the CFG instead of orphaning unreachable exits.
* **CVE-2026-56109 Deallocation on Error Path Detection**: Added analysis in `checks::uaf::uninit` detecting deallocation of uninitialized stack pointers along unchecked error/EOF paths (inequality return checks without dominating `< 0` diversion).
* **CFG Jump Resolution for `goto` and Labels**: Added first-class lowering support in `LoweringContext` (`visit_goto`, `visit_labeled_statement`) wiring basic block jump terminators and control flow edges across forward and backward labels.
* **Out-Parameter Address-Taken Initialization Tracking**: Implemented `is_address_taken_on_all_paths` in `uninit.rs` verifying whether all paths reaching a block execute `Instruction::AddressOf` for a local pointer, correctly recognizing out-parameter initialization.

#### Packgen & Bundling (Engine Purity)

* **Standalone `frensense-packgen` Crate**: Introduced standalone compiler crate responsible for extracting language provider vocabularies (JavaScript/TypeScript, Python, Go, Rust, C) and emitting static binary `.frc` packs.
* **Binary Pack Embedded Knowledge**: Embedded default pack (`frensense-bundler/assets/`) serving as the single source of truth for AST semantic knowledge, decoupling language specifics from engine binaries.
* **Bundle Format v5 & Advisory Expansion**: Added version-branched bundle format supporting `policy_pack` integration, rule structs carrying severity and custom advisory templates, and provenance-ordered `FactTable::merge`.
* **Unified `frensense bundle` Subcommand**: Exposed `frensense bundle <corpus_dir> [output.frc]` directly in the primary CLI with rich documentation under `frensense bundle --help`, enabling users to compile positive/negative corpus pairs into `.frc` bundles without internal crate invocations.
* **Modular Bundling Pipeline**: Extracted the bundle compilation, seed facts ingestion, and replay gate verification into `frensense_bundler::run_facts_pipeline` with strictly scoped helper functions (< 40 lines).
* **Corpus-Driven C Memory Contract Learning**: Verified end-to-end learning from upstream C codebases (`alsa-lib`), extracting 11 interprocedural memory contracts (allocators, deallocators, parameter consumers) directly from source deltas and enforcing the Zero False-Positive contract on patched code.

### Changed

#### Engine Architecture (Purity Refactor)

* **Zero Hardcoded Language Knowledge in Engine Core**: Stripped all provider vocabularies, AST node strings, route patterns, and language-specific hint tables from `frensense-engine`. The engine operates exclusively over abstract compiler IR, SSA memory variables, Steensgaard points-to classes, and data-driven `FactTable` facts.
* **Structured Sink Alerts and Observations**: Replaced hardcoded prose and string templates with structured `CheckerFinding` payloads carrying rule IDs, fact-declared severities, and data-driven observation templates.
* **Memory & Lifetime Vocabulary Dataflow**: Memory allocators, deallocators, and parameter consumption contracts now flow exclusively through `FactTable` facts populated from `.frc` packs.
* **Literal Allocations No Longer Root Freshness**: Program-summary inference no longer marks a function returning an object/array literal (`Instruction::Allocate`) as a fresh factory; freshness roots at the declared allocator vocabulary, so GC-managed objects stay out of allocation-lifetime candidates (juice-shop gate holds at TP 12/12 with FP back to 12; OWASP record unchanged at 26.2%).
* **Modularized UAF Engine**: Decomposed the monolithic `uaf.rs` checker into single-responsibility submodules under `checks::uaf/` (`types.rs`, `discovery.rs`, `must_exec.rs`, `walker.rs`, `uninit.rs`, and `mod.rs`), adhering to strict single-purpose function sizing (< 40 lines).

#### Documentation

* **Benchmark Record Refreshed**: The OWASP Benchmark for Python record is re-scored at **26.2%** score (TPR 28.5%, FPR 2.3%, TP/FP/FN/TN 129/18/323/760, 6s scan) against v0.7.0-preview.5 in `README.md` and `docs/BENCHMARKING.md`, with the full per-CWE table updated; CWE-328 (weak hash) now scores 100% (71/71, zero false positives).

### Removed

#### Engine

* **Legacy Taint Engines**: Deleted obsolete `SvfgTaintEngine`, legacy `TaintEngine`, and `SvfgStore`, removing dead synchronization overhead and reducing memory footprint.
* **`policy.rs` Decoupling**: Deleted monolithic `policy.rs`, migrating fact types and rule schemas directly into engine kinds and packgen definitions.
* **Devtools Binary Separation**: Relocated internal debug and benchmarking runners from engine sources into the dedicated `frensense-devtools` workspace crate.

### Fixed

#### Engine

* **Fixture Seam Resolution**: Resolved all remaining fixture seams across the 116 held-out test corpus, eliminating false positives from undecorated routes and untainted receivers while preserving all true positives.
* **Fallthrough Blindness on `goto` Error Exits**: Resolved an engine blindspot where unmodeled `goto` statements in C AST lowering caused error-diverting guard branches to fall through into subsequent code blocks.
* **Out-Parameter Uninitialized False Positives**: Resolved false positive `UninitializedFree` reports on valid C out-parameter patterns (e.g. `snd_config_hook_load`), ensuring full precision on real-world production codebases.
* **Weak-Hash Selector Coverage Regression**: Credential-context qualification of selector-shape weak-hash rules is now declared per rule in `frensense_lang::policy::WeakPrimitiveRule` (`requires_credential_context`) instead of applied uniformly: `crypto.createHash` stays qualified inside credential-named functions (generic digest utilities remain silent), while explicit weak-algorithm selectors (`hashlib.new('md5')`) fire unconditionally - restoring the OWASP CWE-328 class to 71/71 true positives with zero new false positives (juice-shop gate stays at 12 FP, corpus bundles 8/8).

## \[0.7.0-preview.5] - 2026-09-30

Preview release adding graph-based UAF validation over the store-aware program SVFG, control-dependence gating for guard bypass and policy checks, bounded interprocedural path re-expansion, single-owner function IRs with closure-edge feeding, and an exactly-once detection regression gate.

### Added

#### Engine

* **Graph-Based UAF Validation**: Added `check_with_prog` and `check_all_with_graph`, validating free-to-use flows against store-aware `ProgramSvfg` paths through scan, so a UAF alert requires an end-to-end path rather than a local two-node pattern.
* **Control Dependence Graph**: Added dominator-based CDG analysis (`ir/control.rs`) exposing the set of predicates controlling each block.
* **Predicate-Feeds Guard Gating**: Guard bypass checks now require the guard's predicate to actually control the sink's block (`feeds_predicate`), silencing predicate-blockers that never control the risky path.
* **Policy Trigger-Site Dominance Caching**: Co-occurrence policy checks evaluate requirement satisfaction at trigger sites with dominance caching, so nested requirements resolve without per-node repetition.
* **Bounded Path Re-Expansion**: Forward taint explores beyond the first call boundary with a bounded interprocedural continuation keyed by (function, node, context-block) and a `seen_nodes` revisit guard, resolving deep parameter-plus-closure chains to the declaring function.
* **Detection Regression Gate**: Added `regression_gate_tests.rs` locking every nested-function flow shape (parameter, closure, bound-arrow, deep nesting, policy, sanitizer-negative) to exactly one finding with correct owner attribution, plus cross-shape duplicate-result probes.

### Changed

#### Engine

* **Single-Owner Function IRs**: Every function body is now lowered into exactly one named IR, linked through a new `enclosing_fn` chain; `NodeRole::Function` no longer contributes body copies to the enclosing IR. This removes duplicate findings, misattribution to outer functions, duplicated policy hits, and the linear IR blow-up that nested extractions previously caused.
* **Closure Edge Feeding**: Free use-nodes inside extracted function bodies are fed from the first enclosing function that defines the name, walking the `enclosing_fn` chain until a defining scope is reached (module scope stops the walk), preserving the flows that previously relied on inlined capture copies; callgraph and callback edges are unchanged.
* **Extraction Identity Tracking**: Function identity tracking via named children and `bound_fns` with a statics-only `inside_function`, so every extraction site resolves an owner name (`<fn@N>` fallback for nameless functions).

### Fixed

#### Engine

* **Phantom Const-Function Duplicate Results**: Unnamed const nested functions no longer produce twin IRs and duplicate `<fn@N>` findings; each function resolves a single owner across all nested shapes (verified by duplicate probes: parameter-plus-closure, closure, nested policy, bound-arrow policy, phantom const handler, and returned-arrow cases all return exactly one attributed result).
* **Receiver Access-Path Attribution**: Session-trust receiver access-path tests now search all IRs, since extracted bodies moved from enclosing IRs to per-function IRs.

## \[0.7.0-preview.4] - 2026-09-29

Preview release adding comprehensive verification across all 13 teachable security dimensions, native guard call policy synthesis, candidate guard prioritization and exception filtering, forward taint propagator slot suppression, language-specific receiver sink validation, benchmark CI optimization, and dynamic documentation versioning.

### Added

#### Engine & Verification

* **All 13 Teachable Dimensions Verification**: Implemented comprehensive integration test suite (`tests/all_13_dimensions_test.rs`) verifying that all 13 teachable security analysis dimensions in the engine can be taught via `.frc` bundles: custom sources, custom sinks, custom sanitizers, custom propagators, custom memory allocators, custom memory deallocators, IDOR query keys, IDOR finder sinks, banned argument literals, required argument literals, weak crypto algorithms, guard bypass allowlists, and tool schema policy enforcers.
* **Multi-Language Corpus Verification**: Validated corpus extraction and engine scanning across multi-language implementations (TypeScript, Python, and C).
* **Subsystem Teachability with Built-in Fallbacks**: Extended `FactTable` and `.frc` bundle serialization to teach custom allocators, custom deallocators (wired to `MemorySummaryRegistry`), IDOR query keys and finder sinks, taint propagators, and guard denylist patterns, retaining sound built-in defaults as fallbacks.
* **Bundle-Driven External Wrapper and Policy Detection**: Verified end-to-end detection where opaque external wrappers (such as custom memory deallocators in C causing Use-After-Free and unmodeled execution sinks in TypeScript) that produce zero findings at baseline are successfully flagged with high confidence when taught through a `.frc` bundle, while safe control variants remain cleanly silent.

#### Bundler

* **Native Guard Call Policy Synthesis**: Added candidate generation for `Candidate::Policy` with `PolicyRequirement::GuardCall` for declared triggers, enabling condition branches to teach policy requirements directly.
* **Guard Candidate Ranking**: Added `guard_priority` heuristic to prioritize boolean predicates (such as `test`, `is_*`, and validator calls) over generic function invocations.

#### Docs & Infrastructure

* **Dynamic Docs Versioning**: Configured documentation site to pull live published versions dynamically via registry and GitHub Releases APIs at build time and client runtime with fallback to workspace Cargo metadata.

### Fixed

#### Engine

* **Language-Specific Receiver Sink Filtering**: Restricted IDOR verb sink checks in `is_sink_call` so JavaScript/TypeScript verbs do not trigger false positive sink alerts on native Python dictionary lookups and string operations.
* **Propagator Non-Propagating Argument Suppression**: In `compute_summaries`, suppressed pass-through edges on argument slots not designated as propagating inputs, preventing taint leakage across unrelated parameters in external propagator calls.
* **Backward Taint Engine Receiver Slot Normalization**: Aligned virtual call receiver slots to `usize::MAX` in `BackwardTaintEngine::explore_call_site`, preventing receiver object handles (such as database connections and KV namespaces) from being interpreted as positional argument slot 0.
* **Non-Sink Exploration Gating**: Ensured `explore_call_site` skips call positions when `sink_alert_with_facts` evaluates to `None`, eliminating false-positive backward walks from safe receivers, safe parameterized binding channels, and non-sink methods.
* **Use-Block Guard Dominance Tracking**: Updated `BackwardTaintEngine::explore_from` to evaluate whether a guard branch dominates the block where the tainted variable is consumed (`use_block`), rather than where it was defined (`def_block`), allowing predicate guards (such as `RegExp.test`) to accurately sanitize downstream taint flows.
* **Branch Terminator Preservation in IR Lowering**: Corrected `NodeRole::Branch` lowering to check `matches!(b.terminator, Terminator::None)` before appending `Terminator::Jump(merge_block)`, preserving `Terminator::Return` instructions in early-exit guard blocks and removing invalid control-flow paths into merge blocks.
* **Unary Negation Operation Support**: Extended `GuardMap::build` and `analysis/value.rs` to support `"neg"` and `"not"` unary operator representations alongside `"!"`, properly handling condition polarity inversion for TypeScript and other language lowerings.
* **IR Lowering Pipeline Modularization**: Deconstructed monolithic `lowering.rs` into specialized submodules (`context`, `expr`, `stmt`, `calls`, `binary`, `memory`, `pattern`, `dispatch`), improving readability and maintainability.

#### Bundler

* **Exception Constructor Filtering**: Added `is_exception_name` checks in `frensense-bundler/src/extract/noise.rs`, preventing standard exception and error classes (such as `ValueError`, `SecurityError`, `RuntimeError`, `Error`) from being misclassified as guard validation calls.
* **Fact Extraction Pipeline Modularization**: Deconstructed monolithic `fact_extract.rs` into isolated submodules (`family`, `candidate`, `noise`, `call_analysis`, `propose`, `gate`, `tests`), providing a robust and extensible training extraction pipeline.

#### Language Specs & Facts

* **JavaScript/TypeScript Sink Signatures**: Registered slot-restricted signatures for `prepare` (`&[0]`), `redirect` (`&[0]`), `put` (`&[0, 1]`), `delete` (`&[0]`), `del` (`&[0]`), `set` (`&[0, 1]`), and `append` (`&[0, 1]`) in `JS_SINK_SIGNATURES`.
* **LanguageSpec AST Classification Hooks**: Added `is_cast`, `is_template_string`, `is_destructuring_pattern`, `is_pair_pattern`, `is_ternary_straight_line`, and `unwrap_declarator_node` to `LanguageSpec` to decouple IR lowering from hardcoded grammar node kinds.
* **Predicate Sanitizer Classification**: Added `test` to `JS_SANITIZER_NAMES` and classified it as `SanitizerKind::Full` in `js_classify_sanitizer`; automated guard style recognition for sanitizers matching `test`, `isValid`, or prefixed with `is`.
* **Ambiguous Verb Disambiguation**: Added `set` to ambiguous verb sinks in `facts.rs` to require known client roots (`lodash`, `_`) before alerting, preventing bare `.set(...)` on context objects from being misflagged as prototype pollution.
* **Credential Setter Specificity**: Refined credential sink exclusions to replace bare `"set"` with qualified identifiers (`setPassword`, `set_password`, `setSecret`, `set_secret`).

### Performance

#### CI & Benchmarks

* **Streamlined Vulnerability Benchmarks**: Replaced multi-tag Juice Shop clone with a dedicated, lightweight OWASP Python benchmark runner (`scripts/owasp_benchmark.py`), saving 51 minutes of CI execution time across pipeline runs.

## \[0.7.0-preview.3] - 2026-09-28

Preview release adding interprocedural memory safety contracts,
bundle-learned non-taint analyses, value-aware guard validation,
spatial memory safety, and CallVirtual receiver-binding fixes on top of
0.7.0-preview.2.

### Added

#### Engine

* **Corpus-learned non-taint analyses from `.frc` bundles**: all remaining
  non-taint security analyses can now be learned autonomously from positive
  and negative examples in corpus bundles without user-managed JSON or engine
  recompilation:
  * **Argument-literal & selector policy constraints**: `PolicyRequirement::BannedArgLiteral`
    and `PolicyRequirement::RequiredArgLiteral` evaluated using lattice constants.
  * **Weak cryptography rules**: `WeakCryptoFact` enabling bundle-driven detection
    of weak cryptographic primitives and method selectors in `weak_hash.rs`.
  * **Guard bypass allowlists & credential sinks**: `GuardBypassFact` enabling
    bundle-driven allowlist containment callees and credential setter
    sinks/parameters in `guard_bypass.rs`, marked with `learned: true`.
  * **Tool schema policies**: `SchemaPolicyFact` enabling bundle-driven tool
    registration builders, enforcers, and unbounded numeric parameter keywords
    in `schema_policy.rs`.
  * **Memory contracts**: `MemoryContractFact` enabling bundle-driven custom
    allocators and deallocation wrappers in spatial and temporal checkers.
* **Interprocedural allocation and deallocation wrapper summaries (Limitation M1)**:
  bottom-up interprocedural analysis (`checks/memory_summary.rs`) computing
  memory lifecycle contracts (`returns_fresh`, `return_capacity`, `consumes_params`)
  across arbitrary call chains (`outer_free -> inner_free -> free`), preserving
  allocation provenance across factory and deallocator wrappers.
* **Buffer overflow / out-of-bounds checker (Limitation M3)**: spatial
  memory-safety checker (`checks/oob.rs`) tracking pointer allocation capacities
  and indexed dereferences (`LoadElement` / `StoreElement`) against the interval
  value lattice.
* **Use-after-free and double-free checkers**: ported from the legacy
  analysis tree (`checks/uaf.rs`), featuring a forward path-sensitive finite-state
  machine (`Allocated` -> `Freed` -> `UseAfterFree` / `DoubleFree`) over
  Steensgaard points-to equivalence classes with C declarator unwrapping.
* **Abstract-interpretation value lattice**: constants, string/number
  ranges, and join/meet over branches now flow through the analysis,
  powering a co-occurrence policy checker, weak crypto key size checks,
  and sharper guard decisions.
* **Branch sharpening (Limitation B1)**: predicate narrowing on conditional
  branches (`Terminator::Branch`), refining interval bounds and constant equality
  along true and false successor edges.
* **Value-based range guard validation with GuardMap**: guards such as
  `if len(x) > 0` or `if i < arr.len()` are checked against the value
  lattice; a learned `unless_range_check` requirement is satisfied by a
  guard that provably dominates the sink, not merely by textual
  presence of a call.
* **Co-occurrence policy checker**: generalized `PolicyFact` engine evaluating
  `GuardCall`, `RequireCall`, `NotCall`, and `RangeCheck` across `Function` and
  `Module` scopes.
* **Corpus Source facts for bundles**: `.frc` bundles can now teach the
  engine new taint sources (e.g. framework request properties) that merge
  into the fact table at load time; Python subscript expressions also
  lower correctly so tuple/dict-indexed sources participate in flows.

#### Bundler (`frensense-bundler`)

* **Differential non-taint fact extraction**: the corpus learner now derives
  `WeakCrypto`, `GuardBypass`, `SchemaPolicy`, `MemoryContract`, and arg-literal
  policy candidates from positive vs. negative IR deltas.
* **Zero-regression replay gate validation**: every candidate fact is replayed
  against ground-truth positive and negative corpus families; only facts achieving
  clean separation without false-positive regressions are published into `.frc` bundles.
* **Policy fact proposals**: the corpus learner proposes `Policy` facts
  from labelled check-call families (`NotCall` and `RequireCall` with `Module`
  scope).
* **Family metadata in bundles**: a `[frensense]` comment block
  (observation / impact / improvement / cwe / cvss / owasp / severity)
  in the first 30 lines of a positive example is parsed and written into
  the bundle's pattern entries, so corpus documentation travels with the
  learned facts.
* **Multi-language stem-collision guard**: families whose stem exists in
  more than one language (e.g. `foo.py` and `foo.ts`) are split into
  `<stem> (<lang>)` sub-families with a warning listing the affected
  files, instead of silently mixing languages in one replay.
* **Synthetic-name leak fix**: lowering-internal function names
  (`<fn@byte>`, file-position-dependent) are excluded from learned
  `RequireCall` requirements, so bundles no longer encode requirements
  that can only ever fire on the training corpus.

#### Docs

* **Public corpus authoring guide**: `docs/FRENSENSE_CORPUS_GUIDE.md`
  rewritten as the reference for writing corpus families: quick start,
  naming conventions, the metadata block, policy authoring, verification
  workflow, and common mistakes.

### Fixed

* **Receiver-parameter slot binding in `CallVirtual`**: decoupled caller
  `receiver` from positional `args` in `analysis/forward.rs`. For receiver-less
  callees (JS/TS/Go methods), arguments bind directly starting at positional
  slot 0 without false taint offset. For Rust methods with explicit `self_parameter`,
  receiver binds to `parameters[0]` and positional arguments map to `parameters[i+1]`.
* **Spurious Rust taint rules**: cleaned up `frensense-lang/src/providers/rust_lang.rs`
  by removing bare `"var"`, eliminating spurious JS sinks (`setItem`, `Object.assign`,
  `DOMParser`), and scoping database query sinks (`"find_one"`, `"Collection::find"`)
  so standard Rust `Iterator::find` is not misclassified as a database injection sink.
* **C declarator lowering**: recursive unwrapping of `pointer_declarator`,
  `array_declarator`, and `cast_expression` in `lowering.rs`, ensuring pointer
  allocations in C declarations are correctly assigned to variables instead of
  being dropped as bare expression statements.
* **Policy requirement serialization**: fixed `PolicyRequirement` serialization
  to externally tagged format so bundles containing Policy facts load cleanly.

### Changed

* Engine: guard recognition now consults the value lattice (see
  value-based range guards above); previously guard satisfaction was
  purely call/textual.
* Bundler: check-call comment syntax is language-aware (`#` for
  Python-family files, `//` otherwise).

## \[0.7.0-preview.2] - 2026-09-27

### Added

* **GitHub Actions annotations**: `frensense . --github` emits one workflow
  command per finding (`::error|warning|notice file=…,line=…,col=…::message`)
  with spec-compliant property escaping. Drop it into a CI step and findings
  render directly on the PR's Files Changed tab, with no SARIF upload step.
* **Watch mode**: `frensense watch [path] [options]` re-scans changed files
  (500 ms poll, zero new dependencies) and prints only NEW findings via a
  fingerprint-set diff between rounds. Fixed findings age out of the baseline
  automatically. Accepts the same options as a one-shot scan
  (`--corpus-bundle`, `--lang`, severity/confidence filters).
* **MCP surface expansion**: `frensense-mcp` now exposes three tools.
  * `frensense_audit` (existing): directory audit, now with
    `FRENSENSE_CORPUS_BUNDLE` env support.
  * `frensense_scan_file` (new): single-file scan for agent edit loops, with
    `corpus_bundle` argument and tool-level `unsupported_file` outcomes.
  * `frensense_diff` (new): scan a unified diff (git diff / patch text, or
    `git diff HEAD` plus untracked files) and report only findings on
    added-line ranges; the result answers "does MY change introduce
    findings?".
    All three accept `.frc` corpus bundles so learned facts participate in MCP
    scans exactly as in CLI scans.
* **Stable finding IDs**: fingerprints are now computed over semantic
  coordinates only (file, rule/sink, enclosing function, source); line and
  column are excluded, so a finding that shifts lines after an unrelated edit
  keeps its identity. Baseline comparison (`--compare-baseline`) therefore
  no longer flags shifted findings as regressions, and MCP payloads carry
  `stable_ids` (`FRN-<12hex>@<file>:<line>`). One migration step: regenerate
  pre-existing baselines once with `--emit-baseline`.
* **LSP server**: `frensense-lsp` publishes diagnostics on
  `textDocument/didOpen`/`didSave` for Python, JavaScript/TypeScript, Rust,
  and Go files. Diagnostics carry 0-based ranges, stable IDs in `code`, and
  the taint observation in `message`. Zero new dependencies (hand-rolled
  `Content-Length` framing); the engine stays the single source of truth:
  the server scans the saved file on disk through the same per-file path as
  watch mode and MCP.

### Changed

* `Advisory::identity()` is now the semantic fingerprint (was a
  `(fingerprint, path, line, col)` tuple). Consumers matching on the old
  tuple should match on `fingerprint` instead.
* Engine: containment/equality guard recognition (`x in bar`, literal-sibling
  equality) cuts guarded dataflow paths; constant propagation plus ternary
  branch feasibility prunes infeasible arms of conditional expressions.

## \[0.7.0-preview.1] - 2026-09-26

First public release of the Frensense v0.7.0 dataflow engine.

### Licence

* **GPL-3.0-only**: the engine is free software. All source files carry
  `SPDX-License-Identifier: GPL-3.0-only` headers, all crate manifests declare
  `license = "GPL-3.0-only"`, and the full GPL-3.0 text is included as
  `LICENSE`. Commercial licences for redistribution without GPL obligations are
  available at https://friehub.cloud/licensing.
* **Open-core**: the analysis engine is open; `.frc` knowledge bundles carry
  the detection knowledge.
* **Contributor licensing**: contributions are accepted under GPL-3.0 with a
  lightweight CLA (see `CONTRIBUTING.md` and `CLA.md`). CLA signing is
  automated by a GitHub Action.

### Added

* **Compiler-mode dataflow engine**: the scanner lowers every file to a
  lightweight IR and builds a full program graph: def-use chains, call graph,
  Steensgaard points-to with two-phase constraint solving, heap modelling, and
  an SVFG (Sparse Value-Flow Graph). Findings come from exact reachability
  queries on this graph, not heuristic scoring.
* **Taint-path reporting**: findings include the concrete source-to-sink path
  through the program graph with file positions, not just a confidence score.
* **Two-phase points-to analysis**: constraint-based alias resolution with a
  second propagation phase for call-site-sensitive flow.
* **Memory SSA backend**: a dedicated SSA construction pass over the memory
  model for precise def-use resolution.
* **Multi-language sink model**: unified sink/source modelling across
  TypeScript, JavaScript/TSX, Python, Go, and Rust with per-language providers
  (Oxc for JS/TS, rust-analyzer HIR for Rust).
* **Session-trust and guard-bypass analysis**: checkers for authentication
  guard bypass and session-trust violations on the SVFG.
* **Knowledge bundles (.frc)**: checksummed, versioned archives of patterns
  and replay-verified source/sink/sanitizer facts. Loaded via
  `--corpus-bundle`, auto-discovery of `frensense-corpus.frc` in the project
  root, or the library API. Facts merge into the engine's fact table at scan
  time.
* **MCP server**: `frensense-mcp` exposes the scanner to AI coding agents via
  the Model Context Protocol.
* **CI hardening**: every third-party GitHub Action pinned to an immutable
  commit SHA, egress auditing on all jobs, least-privilege permissions, and
  SLSA L3 provenance on release binaries.

### Notes

* This is a **preview**: the knowledge-bundle format and CLI surface may still
  change before the stable `0.7.0` release.
* The engine detects command injection, SQL/NoSQL injection, SSRF, path
  traversal, IDOR, weak cryptography, XSS, and misconfiguration out of the
  box; `.frc` bundles extend and sharpen detection.
