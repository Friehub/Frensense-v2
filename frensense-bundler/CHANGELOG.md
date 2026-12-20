# Changelog
All notable changes to this crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This crate versions and ships independently of the `frensense` binary, which
pins a compatible range. It owns the `.frc` envelope, the corpus compiler and
its replay gate, the corpus `lint` checks, and the embedded default-pack asset.
`scripts/format-ratchet.py` requires a `BUNDLE_VERSION` bump to be acknowledged
in *this* file, so a format change - not the root changelog - is what records
artifact compatibility.

## [0.12.1]

### Format

- **`BUNDLE_VERSION` is now 14.** `WeakCryptoFact` gained a trailing
  `language: Option<String>` field, so bincode's positional layout for the
  `weak_crypto` variant moved; an older binary must refuse the new bundle by the
  envelope version rather than misdecode it. The embedded
  `frensense-default.frc` asset is regenerated against the new envelope.

### Changed

- **The embedded default pack carries the expanded auth vocabulary.** The
  asset was regenerated from `frensense-packgen` after its authentication and
  credential-route hint lists grew, so consumer scans of the embedded pack see
  the same route-auth vocabulary the generator ships. The asset moves
  130955 -> 131805 bytes and `packgen --check` matches; the fact vocabulary
  fingerprint is unchanged because no hint kind or wire variant moved.

### Fixed

- **The replay gate now certifies IDOR (absence/guard) corpus families instead
  of accepting a separating twin by accident.** Three gaps let a family teach
  a finder fact with no proof that the guard was the difference:
  1. A voting family that already separated at baseline (the engine's built-in
     checker knew another call in the positive) was still counted as evidence
     for the new candidate. Such a *passenger voter* is now rejected for every
     candidate except memory contracts, whose training pair supplies an
     abstraction even when the built-in analyzer already separates it.
  2. IDOR twins are checked for attribution: the negative must be the positive
     plus a guard binding (`shape::shape_delta` reports 0 removed tokens and at
     most 32 added tokens), so a rewritten handler or a dropped branch cannot
     certify a finder.
  3. Guard necessity is proved by ablation: with an `IdorFinderSink` candidate
     applied and `auth_guard_hints` cleared, the negative must alert under the
     authorization checker. A negative that stays silent because of an unused
     record or a constant comparison is rejected.

- **IDOR-class corpus families propose their finder facts.** A family with a
  `class:` naming IDOR/`authz.*` now proposes `Candidate::IdorFinderSink` from
  the positive twin's finder call and request-derived identity payload keys
  (keyword argument names and object-literal fields), provided the negative
  calls the same finder. The candidate is published as a language-scoped
  `LanguageIdorSink` when the family language is known, and the bundler's
  `apply_candidate` mirrors the engine wire installation (finder sinks, global
  keys and a `Resource` sink signature with the per-call keys), so gate trials
  and the final bundle scan the same fact. Verified with JS/TS object, Python
  dict and Python keyword families: each publishes
  `LanguageIdorSink { language, call, keys }` and separates its twins, while
  non-attributable negatives, constant guards and passenger voters publish no
  IDOR finder.

- **The embedded `frensense-default.frc` asset was regenerated for the
  `0.12.1` generator stamp.** Facts are unchanged (2153 entries); only the
  version byte in the envelope moved with the crate version.

- **Learned weak-crypto facts are scoped to the family's language.** Both
  proposal paths (`weak-call:` and the selector literal) now set
  `WeakCryptoFact::language` from the family's spec, so a Python rule no
  longer fires on a TypeScript call with the same name. The bundle loader's
  "applies to every language" note now only covers genuinely unscoped facts.

## [0.12.0]

### Format

- **`BUNDLE_VERSION` is now 13.** The fact vocabulary gained the
  `LanguageHttpClient` variant (wire index 43) and the `HintKind::BenignMember`
  hint (hint index 10). `LanguageVocab` also gained `http_clients` and
  `benign_member_paths`. The payload carries new variants, so an older binary
  cannot decode a v13 bundle. `FACT_VOCABULARY_FINGERPRINT` moves to
  `0x87492ee68d3e583d`. The workspace made this change without a changelog
  record; this entry records it before 0.12.0 ships.

### Changed

- **The crate now depends on `frensense-engine` 0.16.0 and
  `frensense-lang` 0.10.1.** The previous release on crates.io (0.11.0)
  required `frensense-engine` 0.11.0, so a consumer that also used a newer
  engine had two engine crates in one graph and the `LearnedFactEntry` types
  did not match. This release pins the bundler to the engine it is built
  with. The `.frc` format is unchanged: `BUNDLE_VERSION` stays where 0.11.0
  left it.


## [0.11.0]

### Format

- **`BUNDLE_VERSION` 12.** The fact vocabulary gained the trailing
  `LanguageSinkScopedRole` variant (`language_sink_scoped_role`), which fixes
  package-scoped sink rows installing as `Other`: a scoped row has no universal
  `LanguageSink` twin to inherit a role from, so `mongoose.findOneAndUpdate`
  and its siblings reported without their class and no role-gated sanitizer
  could reach them. The variant is appended, so the payload layout is
  unchanged and v4-v11 bundles still decode through the same readers; the
  envelope moves because an older binary cannot decode the new variant.

### Changed

- **Corpus trigger declarations now use the same `[frensense]` block parser as lint and metadata.**
  `check-call` was previously discovered in any leading comment, even though
  lint and advisory extraction required the marked block; it is now read only
  from that block, and the lint key list comes from the same schema. Standalone
  `check-call` comments no longer silently teach a trigger. The shared
  30-line metadata-header limit now governs extraction and lint, with boundary
  coverage.
- **Bundle trust filtering and side-table joins are indexed once per evaluation.**
  Effective-fact loading previously rescanned sanitizer scopes and policy
  lifecycle rows for each fact, then rescanned facts and argument scopes for
  each sanitizer scope. This quadratic join is now built from keyed indexes,
  retaining first-row collision behavior while avoiding repeated full-table
  scans. Alongside indexed engine installation, the full 1,230-case OWASP
  run with the 5,000-fact bundle dropped from 389s to 207.5s (about 47%
  faster) with unchanged results.
- Learning evidence is now capped per distinct candidate fact instead of per
  class/language family group. Independent candidate facts from the same
  language can all be proposed, while each fact still requires bounded,
  shape-diverse evidence; a saturated fact no longer suppresses other facts
  taught by the same family.
- Replay now indexes candidate calls to prepared families, and the joint
  sink/sanitizer pass indexes rejected candidates by their voters. Gate trials
  no longer walk every family for every named-call candidate or repeatedly
  rebuild its already-published fact context.

- The replay pipeline, versioned payload definitions/decoder, and FRC
  header/envelope I/O are split into focused modules behind their existing
  facades. Exported paths, replay ordering, and bundle bytes are unchanged.
- Guard-bypass and schema-policy proposal discovery now live in their own
  module. Positive and negative IR lowering is shared across proposal lanes
  instead of independently lowering the same corpus variants; schema builder
  and enforcer discovery now use one common method filter. Proposal ordering
  and emitted candidates are unchanged.
- Trigger-policy proposals, argument-literal policies, and source inference
  have been moved out of the proposal coordinator into focused modules. The
  two policy paths now share negative-variant guard evidence evaluation.
- Taint delta proposals (sanitizers, declared sources/propagators, and unknown
  sinks) now form their own pass, leaving `propose_with_trace` to coordinate
  the domain-specific proposal lanes and their trace output.
- The corpus lint implementation is split into focused modules for corpus
  discovery, metadata validation, similarity, diversity, replay verdicts, and
  output. Existing `lint::...` public paths remain available; lint behavior is
  unchanged.

### Fixed

- **A literal diff no longer publishes weak cryptography outside a `crypto.*`
  class.** `argument_candidates` emitted a `WeakCrypto` fact for any positive
  argument literal the negative did not repeat, so a `net.insecure_bind`
  family teaching `app.run(host="0.0.0.0")` also published
  `learned_weak_crypto_run_0.0.0.0` (CWE-1327 on a bind address). The
  candidate is now gated on the family's declared class starting with
  `crypto.`; the literal diff still teaches its policy.
- **The joint sink/sanitizer trial judges the pair against the family's
  baseline tables, not the accumulated gate context.** A previously published
  policy that happened to separate a sibling family made an unrelated
  sink/sanitizer pair look separating, so `Telnet`/`SSHClient` published as
  inert passengers (`SSHClient` is a receiver, not an argument sanitizer and
  never cuts the negative). `trial_pair` now applies the pair to
  `fam_tables`' built-in table, so only a pair that separates on its own
  publishes; the legitimate sink+sanitizer case is unchanged.

## [0.10.0]

### Breaking

- **`LoadedBundle` gained fields and `SanitizerArgScope` is `#[non_exhaustive]`.**
  A consumer that builds or destructures either type must go through the
  loaders; the slot table is data the payload owns, so it stays extensible.

### Format

- **`BUNDLE_VERSION` is now 9.** The v9 payload adds `sanitizer_args`: the
  argument slots each learned sanitizer validates, authored per corpus family
  with `[frensense] sanitized-args:` or proven by the build (see below). Exactly like the class scope it rides in
  a side table, because the engine's `SanitizerFact::sanitizes_args` has no
  wire variant. `LoadedBundle` gains `sanitizer_args`, and
  `effective_sanitizer_scopes` now returns an `EffectiveSanitizerScope` that
  joins the class scope with the declared slots, so a consumer applies both
  with one `FactTable::qualify_sanitizer` call. v6, v7 and v8 bundles still
  load unchanged, with empty tables and the legacy "all arguments" reading.

### Added

- `[frensense] sanitized-args: <slot>[, ...]` on a corpus family: the slots a
  declared sanitizer actually inspects (`sanitizer: check` +
  `sanitized-args: 1`). The build-time cross-class canary replays the fact
  with the same qualification, so a narrowed fact that stops separating a
  family's negative fails the build instead of shipping.
- **Proven argument slots.** A sanitizer whose families author no
  `sanitized-args:` line is probed instead of left unqualified - guard-style
  facts through the guard map, transform facts through the argument edges
  their cut covers. The published fact, narrowed to one slot, is replayed
  against the families that taught it, and a slot that still silences their
  negatives while they alert with no fact at all is a slot the corpus proves.
  The probe spans the call's observed arity (`max_call_arity`), so it tries
  every argument position the samples pass and never stops at a fixed number
  of slots. A fact no probe pins keeps the legacy all-arguments reading, so the
  build never narrows one on a guess. This is the in-tree producer of slot
  sets: a corpus build now ships them with no authoring at all.
- `SanitizerArgScope` and `BundlePayloadV9` payload types,
  `EffectiveSanitizerScope`, and `LoadedBundle::sanitizer_args`.

### Changed

- The extraction pipeline is split by responsibility: the joint sink/sanitizer
  pass lives in `extract/joint.rs`, the vote map and declared-fact folding in
  `extract/votes.rs`, the call names a candidate depends on in
  `extract/scope.rs`, and the proposal passes in `extract/propose/`. The
  factory, the candidate applier and the V4 payload types are likewise
  submodules of their parents. No behaviour or bundle-format change.

### Fixed

- `bundle verify` now rebuilds consumer tables in the same order the scan
  runner does: the embedded default pack's entries and store-sink base kinds
  at `Spec`, then the bundle's facts and side tables last-wins. It previously
  started from the empty spec seed and joined only the bundle, so a positive
  that the engine's built-in rules already flag replayed as quiet and every
  such family failed verification (V001/V002) even though the CLI alerts on
  it. The replay now matches the consumer path it claims to mirror.

## [0.9.0]

### Breaking

- **`BUNDLE_VERSION` is now 8.** A v8 payload carries two metadata tables
  beside `learned_facts`: `sanitizer_scopes` (the sink classes a learned
  sanitizer was proven to defeat, plus the teaching family) and `policy_meta`
  (a policy's reporting tier and lifecycle state). A binary that speaks an
  older version refuses a v8 bundle at the version gate rather than failing
  inside serde; v6 and v7 bundles still load unchanged, with empty tables and
  the legacy unscoped reading.
- `LoadedBundle` gains `sanitizer_scopes` and `policy_meta`, and
  `effective_learned_facts` now filters sanitizers through the scope table.
  The engine's published fact types must keep their shape, so class scope and
  policy metadata are no longer carried by `LearnedFactEntry` variants:
  consumers apply them with the new `effective_sanitizer_scopes` and
  `policy_tier`.
- `LearnedFact` (extraction output) gains `classes` and `family`, the source
  of the published scope table.

### Added

- `BundleTrust` (`Certified`, `Community`, `Custom`) recorded in the bundle
  header, and `--trust` on the bundler CLI. A custom bundle ships no
  sanitizers; a community bundle ships only sanitizers that are both
  class-scoped and name-scoped (package/receiver). `LoadedBundle` is the
  single enforcement point, so every consumer sees the same filtered set.
- Cross-class counter-probe gate: a learned sanitizer is published only if
  every corpus family whose class it does not cover keeps alerting with the
  fact installed, so a cross-class fact fails the build instead of silencing
  another class in the field.
- Authored-policy gate and lints S020–S024 for sanitizer and policy scope
  hygiene.
- `LoadedBundle::effective_sanitizer_scopes` and `LoadedBundle::policy_tier`:
  the filtered class scopes and reporting tiers a consumer installs and
  reports, including the `removed` (dropped) and `deprecated` (loaded, demoted
  to Info, announced) policy lifecycles.
- `corpus lint` check **C007**: a family whose class id is not one the engine
  resolves for a sink (`ENGINE_CLASS_IDS`) is warned about, with a nearest-class
  hint (`redirect.open` -> `net.open_redirect`). A sanitizer learned from such
  a family is scoped to a class that never matches, so it can never cut and the
  family teaches nothing, with no message saying why. A test pins the list to
  `frensense_lang::severity::sink_class`.
- `LoadedBundle::withheld_sanitizers` and `withheld_sanitizers_notice`: how many
  sanitizer facts the bundle's trust tier or missing class scope withholds, and
  the one-line explanation the CLI prints.

## [0.8.2]

### Changed

- **The embedded default pack was regenerated.** `frensense-packgen` now
  includes package-scoped vocabulary for Next.js (`next/server`, `next/navigation`,
  `next/headers`, `next/cache`), Vue 3 & Pinia (`vue-router`, `@vue/router`, `vue`,
  `pinia`), NestJS (`@nestjs/typeorm`, `@nestjs/mongoose`), and Nuxt 3 / Nitro /
  ofetch (`h3`, `ofetch`, `nuxt`). No `BUNDLE_VERSION` change: the fact shape
  is unchanged, only vocabulary entries were added.

## [0.8.1]

### Changed

- **`lint` uses the shared severity vocabulary.** `SEVERITIES` was a private
  copy of the six corpus labels; `M003` now validates with
  `frensense_lang::severity::Severity::parse_label` and lists
  `SEVERITY_LABELS`, so a label the CLI and MCP accept cannot fail corpus lint
  (or vice versa). The error code and text are unchanged.
- **The embedded default pack was regenerated.** `frensense-packgen` now
  declares the Python `xpath`/`XPath` sink slots (argument 0 is the expression,
  the rest are query bindings) and the `getvalue` receiver propagator, and drops
  the receiver-wide `get` rule in favour of the engine's keyed store edge. No
  `BUNDLE_VERSION` change: the fact shape is unchanged, only the vocabulary
  entries moved.
  leaves `message` empty on the built-in weak-hash, insecure-config and
  key-size rules; the engine renders those observations from the
  `frensense-lang` templates instead of a second copy in the pack. No
  `BUNDLE_VERSION` change: the fact shape is identical, only string content
  moved.

## [0.8.0]

### Breaking

- **`BUNDLE_VERSION` 6 -> 7: bundles now record the fact-vocabulary
  fingerprint and the engine that built them.** A `.frc` stores fact entries by
  variant position (bincode is positional), so it is only decodable by an
  engine speaking the same vocabulary. Version 7 makes that explicit in the
  header instead of surfacing a mismatch as an opaque serde decode error:
  - `BundleHeader::vocabulary` — the writing engine's
    `FACT_VOCABULARY_FINGERPRINT`. Checked **strictly** on load; a mismatch is
    refused with both values named and a rebuild instruction.
  - `BundleHeader::requires_engine` — an optional coarse engine range
    (`EngineRequirement`) for corpus authors who want a policy bound.
  - `BundleHeader::built_by_engine` — diagnostics only.

  Compatibility is **one-directional**: v6-and-earlier bundles still load
  (they carry no fingerprint, so there is nothing to compare, and are marked
  `is_legacy()`), but a v7 bundle built for a newer vocabulary is refused by an
  older binary at the version gate before any payload decode. Rebuild a corpus
  bundle with a matching engine when this happens.
- **`Candidate` is now `#[non_exhaustive]`**, and its `Check` variant gains a
  `package` field (with `unbounded_product` on `IntegerOverflowRule`).
  `FamilyMetadata` and `PreparedFamily` likewise gain fields
  (`require_arg_keys`, `unbounded_product`, `guards`, `cwe`). Adding a field to
  a public enum variant is a breaking change under Cargo's `0.x` rules; the
  `0.8.0` line absorbs it and `non_exhaustive` keeps future variant-field
  additions minor-compatible. `cargo semver-checks check-release
  --release-type patch` against the published `0.7.0` reports 3 major checks
  failing for these.

### Added

- **`frensense-bundler lint` / `frensense lint <corpus>`**: a corpus pre-flight
  that exits `0` when the corpus is acceptable, `1` when any error (or any
  warning under `--strict`) is found, and `2` on a usage error. The `frensense`
  binary exposes the same entry point so curators need one executable.
- **What `lint` checks**: file layout and naming (missing or orphaned twins,
  incomplete held-out pairs, cross-language stem collisions), the `[frensense]`
  metadata block (required keys, unknown-key suggestions, duplicate keys,
  placeholder prose, severity/CWE/cvss syntax), the class registry
  (`bug_classes.json`: unknown class ids get a nearest-match hint, and every CWE
  must belong to the declared class), provenance (`source:` form, CVE/GHSA/RUSTSEC
  ids must exist in the offline advisory index and agree with the CWE),
  cross-family diversity (near-duplicate call sets, structural clones, families
  that teach identical or subset facts), and the family's declared `purpose:`
  against what the bare engine actually does with the pair.
- **`PU004`: a family that would teach nothing now says so, with the reason**.
  A pair can satisfy every layout, metadata and purpose check and still
  contribute no fact: the declared premise holds (knowledge with a silent
  positive, precision with a noisy negative), yet the only facts it proposes do
  not separate its own twins, so the replay gate publishes nothing and the
  bundle scans both files exactly as the bare engine did. Lint now trials each
  proposed fact against the family the way the gate's vote does and reports the
  closest candidate with the engine verdict that sank it - e.g. `none of its 2
  proposed fact(s) separates the pair; closest is sink:rawQuery
  (positive_alerts=true, negative_alerts=true): the positive alerts but so does
  the negative`. It also names the opposite case (the fact changes no verdict)
  and the no-candidate case (the twins differ in no learnable source, sink,
  sanitizer, guard or check call). Anchors are exempt, and the warning only
  fires where the declared purpose's premise is actually true, so a family never
  gets both PU001/PU003 and PU004 for the same mistake.
- **Lint flags**: `--classes <file>`, `--advisories <file>`, `--strict`,
  `--require-heldout`, `--no-gate` (skip the scan-based purpose and
  teachability checks), `--dup-threshold <0..1>`, `--json`, `--coverage`
  (class x language coverage counting only error-free families).
- **Package-scoped learned facts** (carried over from the 0.7.0 line): a
  candidate fact may declare `package: <framework>` in its corpus metadata and
  is then bound to files that import or declare that package, with the bundler
  quarantining candidates whose voting family never imports it.
- **`frensense bundle info --json`**: reports the bundle's magic, format
  version, writer engine, vocabulary fingerprint, optional engine requirement,
  learned-fact counts by kind, pattern count, payload size and BLAKE3 checksum.

### Changed

- **Corpus lint accepts the module-container extensions**: `vue` now joins
  `ts`/`tsx`/`js`/`jsx`/`mjs`/`cjs`/`mts`/`cts` in `lint`'s supported
  extension set (previously only the core list), so a corpus can author Vue
  SFC families — and the docs-site scanner's `mjs`/`cjs` twins no longer
  need the old `ts`/`js` sidestep. The fact extractor lowers every family
  through the shared harness, so a `.vue` positive/negative pair is facted
  from exactly the IR the engine scans.

- **Regenerated embedded default-pack asset** (`assets/frensense-default.frc`):
  the guard denylist now carries `'` and `"` beside `..`. An early return on a
  quote (`if "'" in bar: return`) is the string-literal counterpart of the
  traversal rejection the denylist already modelled, so XPath/SQL/shell
  guards built that way now suppress the value instead of leaving it to reach
  the sink. Default pack 92,701 -> 92,727 bytes. OWASP BenchmarkPython FP
  40 -> 32, TP unchanged at 172, score 32.9% -> 33.9%. The generator half is
  in `frensense-packgen`.
- **Regenerated embedded default-pack asset** (`assets/frensense-default.frc`):
  stripped cross-language sink contamination from the Python/Go/C/Rust vocab
  tables (foreign JS/Node/Express/Prisma/Cloudflare APIs that were false-positive
  factories for the host language) and de-duplicated the propagator tables.
  Re-emitted under the v7 envelope so it records its fact-vocabulary
  fingerprint; a `v7` asset is readable by `BUNDLE_VERSION >= 7` engines only.
  Default pack 93,036 -> 82,697 bytes after the purge, then 92,422 -> 92,701
  bytes once the C buffer vocabulary grew. See `docs/FORMATS.md` for the
  artifact version table and bump rules.
