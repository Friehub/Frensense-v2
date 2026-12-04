# Probes

Capability probes that run through the **real binary**. They exist because unit tests
could not see the defects that matter here: a shape the engine cannot follow, a fact a
bundle teaches but a TypeScript file never receives, a verdict that changes with how the
path was typed.

```
python3 suites/probes.py engine   --bin target/release/frensense --report probes.md
python3 suites/probes.py bundler  --bin target/release/frensense --report bundler-probes.md
python3 suites/probes.py selftest --bin target/release/frensense
```

Exit 0 = every probe behaved as declared. Exit 1 = a regression, a new failure
(`UNEXPECTED`), or a known gap that now passes (`PROMOTE`). Exit 2 = the harness failed.

## Engine probes (`suites/probe_gen.py`)

Juliet-style: each probe is a small program built from independent dimensions.

| axis | dimensions |
|---|---|
| `receiver` | 12 JS/TS shapes (plain function, object literal, class, static, class field, constructor `this.x =` arrow/function, prototype, factory...) x 5 call contexts (express callback, handler, NodeGoat-style handler constructor...) x sink x JS/TS; 7 Python shapes |
| `crossfile` | the same receivers with the definition in another module |
| `flow` | 19 JS and 18 Python data flows (template literal, destructure, spread, callback, promise, try/catch, tuple unpack, lambda...), three sink spellings |

Every `finding` probe has a control twin (constant instead of the source) and flows that
must kill taint are `quiet`. Each probe is scanned **on its own** (the engine collapses
identical findings across files, so a batch scan hides misses) and again as a bare file
name; the two modes must agree.

### Known gaps are reviewed code, not a baseline

A shape the engine misses is declared in `probe_gen.GAPS` with the issue that tracks it.

- missed and declared: `known-gap`, run passes
- missed and not declared: `UNEXPECTED`, run fails
- passes but declared: `PROMOTE`, run fails until the entry is deleted

There is no baseline file to regenerate. A new test for a defect must fail on the current
build before it is accepted.

### Adding a probe

Add a template to `JS_RECEIVERS`, `JS_FLOWS`, `PY_RECEIVERS` or `PY_FLOWS`, run it, and
either it passes or you add a `GAPS` entry with an issue id. Do not widen a predicate to
make a failure disappear.

## Bundler probes (`suites/bundler_probes.py`)

Builds a real `.frc` from `probes/bundler/<set>/corpus`, then scans `cases/` with `-b`.
`expected.json` declares what each family and case must do and which issue tracks a gap.

Generated from every family that taught something:
- sibling extensions (`.js .jsx .mjs .cjs .ts .tsx .mts .cts`): a fact must apply to all
- package control: the same code on another package must stay quiet

Invariants: the build is deterministic and reads back; `bundle` refuses a corpus that
fails `lint`; no family is skipped silently; no pattern ships for a family that taught
nothing.

## Self-test

`selftest` runs every engine probe against a scanner that reports nothing and one that
reports everything, and requires the runner to flag exactly the probes it should. A
suite that cannot fail is not a suite.

## CI

Not wired into `.github/workflows` yet. Suggested job after the release build:

```
python3 frensense-bench/suites/probes.py selftest --bin target/release/frensense
python3 frensense-bench/suites/probes.py engine   --bin target/release/frensense
python3 frensense-bench/suites/probes.py bundler  --bin target/release/frensense
```
