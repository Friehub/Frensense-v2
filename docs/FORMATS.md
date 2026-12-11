<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (c) 2024-2026 Friehub. All rights reserved. -->
<!-- Commercial use requires a separate license: https://friehub.com/licensing -->

# FORMATS — artifact version contracts (Phase 6.3)

Every Frensense artifact that outlives the process that produced it carries a
version. This page is the **single table** of those versions: what each number
means, where it is enforced, and the rule for bumping it. If you are about to
add a serialized field, an enum variant, or a report key, read the matching row
first.

The rule that motivates the whole page: **a `.frc` bundle stores fact entries
by variant position** (bincode is positional and non-self-describing). So a
bundle is only decodable by an engine whose fact vocabulary matches the one it
was built against. Two numbers encode that contract, and a ratchet keeps them
honest.

## The version surfaces

| artifact | version constant | where it lives | enforced by | bump when |
|---|---|---|---|---|
| `.frc` envelope | `BUNDLE_VERSION` (currently **13**) | `frensense-bundler/src/format/frc/header.rs` | `read_bundle_parts` rejects `version > BUNDLE_VERSION` with a clean error | any serialized field is added to the header or payload, **or** the fact vocabulary moves |
| fact vocabulary | `FACT_VOCABULARY_FINGERPRINT` (FNV-1a 64) | `frensense-engine/.../facts/vocabulary.rs` | `check_engine_compatibility` refuses a fingerprint mismatch by name; the engine test `vocabulary_fingerprint_is_committed` fails the build on drift | a `HintKind` or `LearnedFactEntry` variant is added, removed, reordered or renamed |
| report schema | `REPORT_SCHEMA_VERSION` (currently **3**) | `src/lib.rs` | golden tests in `src/cli/reporting.rs` and `src/reporter.rs` | a key is renamed, removed, or changes type in JSON / SARIF output |
| identity schema | `IDENTITY_SCHEMA_VERSION` (currently **1**) | `src/identity.rs` | `identity_reports_this_build` test | a key in `--version --json` is renamed, removed, or changes type |
| oldest readable envelope | `MIN_SUPPORTED_VERSION` (currently **4**) | `frensense-bundler/src/format/frc/header.rs` | `read_bundle_parts` rejects older envelopes with a rebuild instruction | you deliberately drop support for an old envelope shape |
| serialized `FunctionIR` (serde, `serialize` feature) | none: the identifiers are fixed-width by type | `frensense-engine/src/ir/wire.rs` | `ir::wire` writes every identifier and source offset as `u32` and refuses a value that does not fit; `identifiers_encode_four_bytes_wide` and `lowered_ir_round_trips_through_the_wire_ids` fail on drift | any `#[serde(with = ...)]` field is added or removed, or an in-memory width changes |
| SVFG artifact (`svfg/v1`) | `SVFG_SCHEMA_VERSION` (currently **1**) + `IR_FINGERPRINT` (FNV-1a 64) | `frensense-engine/src/graph/svfg/artifact.rs` | `SvfgArtifact::from_bytes` rejects version or fingerprint mismatches by name; `arg_index` is `u32` and `u32::MAX` marks a receiver in both the artifact and the `Svfg` serde form; `ir_fingerprint_is_committed`, the pinned bytes in `frensense-engine/tests/fixtures/svfg-v1-flow.svfg` (`svfg_v1_wire_bytes_are_pinned`), and `format-ratchet.py` fail on drift | any `SvfgArtifact` wire field, `NodeKind`/`EdgeClass`, or IR instruction/terminator tag changes |

## How the numbers relate

```
HintKind / LearnedFactEntry variants
        │  (ordered, positional on the wire)
        ▼
FACT_VOCABULARY_FINGERPRINT   ─── recorded in every v7+ bundle header
        │                              (`BundleHeader::vocabulary`)
        │  must move together
        ▼
BUNDLE_VERSION                ─── the envelope gate; a v6 header carries no
                                   fingerprint and loads as `is_legacy()`
```

- **Old bundle → new binary:** a v6 bundle has no fingerprint, so there is
  nothing to compare; it loads, marked legacy.
- **New bundle → old binary:** the envelope gate refuses a *newer*
  `BUNDLE_VERSION` before any payload decode; an equal version with a moved
  fingerprint is refused by `check_engine_compatibility`, which names both
  values and tells the user to rebuild.

The changelog claim "existing corpora remain compatible" is therefore
**one-directional** (old→new only). The fingerprint check is what makes the
reverse direction safe to distribute.

## The identity surface

One object answers "which engine, which vocabulary, which pack, which
schemas" for every artifact a build produces:

```bash
frensense --version --json
frensense bundle info <file.frc> --json
```

It reports the crate version, `git_sha` (populated only when built with
`FRENSENSE_GIT_SHA` set), `bundle_format`, `fact_vocabulary_fingerprint`,
`report_schema`, and the default pack's BLAKE3 digest. The release pipeline
asserts the reported `version` matches the tag before publishing, and stamps
the same identity into the annotated tag's message.

## Reports

JSON and SARIF both carry a `producer` block identifying the exact engine,
fact vocabulary, and default pack that produced a set of findings:

- JSON: top-level `schema_version` and `producer`.
- SARIF: `tool.driver.properties.frensense`.

A consumer can therefore attribute any report to a specific engine build
without guessing from the crate string.

### The telemetry payload

`analysis` is versioned separately from the report envelope
(`analysis.schema_version`, currently `1`) and is documented in
[TELEMETRY.md](TELEMETRY.md): the field inventory, which keys are exact counts
and which are capped samples (`*_sample`), and the `FRENSENSE_TELEMETRY_PATHS`
switch that decides how much of a path the payload keeps.
`analysis.collection` is always `"local"`: the payload is written into the
report the caller asked for and transmitted nowhere.

## The ratchet

Two independent halves keep the contract from drifting silently:

1. **Byte-level (build-time).** `frensense-engine`'s
   `vocabulary_fingerprint_is_committed` test recomputes the FNV-1a over the
   ordered vocabulary and fails if it differs from the committed constant.
   `HintKind::index` and `LearnedFactEntry::wire_index` are exhaustive
   `match`es, so *adding* a variant is a compile error that lands the
   developer next to the vocabulary lists.

2. **Source-and-prose level (CI).** `.github/scripts/format-ratchet.py` reads the
   committed constants and fails unless a moved fingerprint comes with a moved
   `BUNDLE_VERSION` **and** a changelog line acknowledging the new version. It
   runs first in `.github/scripts/local-ci.sh` (step 0/7) because it needs no build.

## Checklist: changing the fact vocabulary

When you add, remove, reorder or rename a `HintKind` or `LearnedFactEntry`
variant, in the **same** change:

1. Append the variant to `HintKind::ALL` / `LearnedFactEntry::VARIANT_TAGS`
   (the compile error points you here).
2. Update `FACT_VOCABULARY_FINGERPRINT` to the value the failing test reports.
3. Bump `BUNDLE_VERSION` in `frensense-bundler/src/format/frc/header.rs`.
4. Regenerate the default pack: `cargo run -p frensense-packgen -- --out`.
5. Note the bump and its compatibility consequence in
   `frensense-bundler/CHANGELOG.md`.
6. Run `python3 .github/scripts/format-ratchet.py --update` to tighten the
   baseline, then the full gate (`./.github/scripts/local-ci.sh`).
7. Rebuild any published corpus `.frc` with the matching engine.

## Checklist: changing the svfg/v1 wire format

When you add, remove, reorder or rename an `SvfgArtifact` field, a `NodeKind`
or `EdgeClass` variant, or an IR instruction/terminator tag, in the **same**
change:

1. Bump `SVFG_SCHEMA_VERSION` in `frensense-engine/src/graph/svfg/artifact.rs`.
2. Update `IR_FINGERPRINT` to the value `ir_fingerprint_is_committed` reports.
3. Regenerate the pinned bytes: `FRENSENSE_WRITE_SVFG_FIXTURE=1 cargo test -p
   frensense-engine --lib svfg_v1_wire_bytes_are_pinned`.
4. Note the bump in `frensense-engine/CHANGELOG.md` (`format-ratchet.py` reads
   it), then run `.github/scripts/format-ratchet.py --update`.

Raise `MIN_SUPPORTED_SVFG_VERSION` only when you deliberately stop decoding an
older artifact.

`docs/FRENSENSE_CORPUS_GUIDE.md` covers authoring the corpus itself; this page
covers the version contract those bundles ride on.
