---
title: Engine design
description: How the Frensense engine is built — crate layering, the eleven-stage pipeline, the program graph, and the algorithms behind taint, guards, policy and reporting.
---

# Engine design

This page is the deep dive behind [the architecture overview](/architecture/): what
the layers are, what each stage of a scan produces, and what the algorithms
actually do. It is written for someone who needs to predict the engine's
behaviour, not just run it.

Two rules carry most of the design:

- **The IR is pure data.** It knows nothing about taint, sources, sinks or
  security vocabulary, so a lowering change can never encode a finding.
- **`checks` holds mechanism, not knowledge.** Built-in checks are bootstrapping
  oracles ("how to look"); what *concludes* a violation is a fact in the fact
  table, which ships as data (see [Bundles](/bundles)).

## Crate layering

Each layer may only depend on the ones above it. Knowledge (what a framework's
source, sink, sanitizer or policy is) stays out of mechanism (how to look at a
program).

```text
  consumers            frensense (CLI)   frensense mcp   frensense lsp   bundler replay gate
                            \________________|_______________|_________________/
                                                     |
  engine                       +---------------------------------------------+
  (frensense-engine)           |  scan            stable query API           |
                               |    |                                        |
                               |  harness  ->  lowering -> FunctionIR -> SSA |
                               |    |                                        |
                               |  checks          non-dataflow detectors     |
                               |    |                    |                   |
                               |  analysis             graph                 |
                               |  (backward taint,     (callgraph, heap,     |
                               |   forward, value)      SVFG)                 |
                               +---------------------------------------------+
                                                     |
  knowledge            frensense-lang (specs, severity, rule cards)
                       frensense-packgen -> embedded default pack (.frc)
                       consumer .frc bundle
```

The root crate is the *consumer*: the engine emits verdicts, the root crate
decides what becomes a reported advisory.

## The pipeline

Eleven stages, in execution order. A change to a stage's contract is a change
to everything downstream of it.

| # | Stage | Code | In → out |
| --- | --- | --- | --- |
| 1 | Collect | `engine::files::collect_files_with` | path → supported/unsupported files, exclusions |
| 2 | Group | `runner::run_observed` | files → language groups scanned independently |
| 3 | Build knowledge | `build_spec_tables` + `apply_language_entries` + `bundle_scopes::apply` | spec → `TaintConfig` + `FactTable` |
| 4 | Lower | `scan::ProgramBuilder::add_file` | source + spec → `FunctionIR` |
| 5 | SSA | `ir::ssa::SSABuilder::build` | `FunctionIR` → SSA with phi at merges |
| 6 | Program graph | `analysis::forward::ProgramSvfg::new_with_module_aliases` | IRs → callgraph, heap, SVFG |
| 7 | Non-dataflow checks | `checks::check_all_with_telemetry` | IRs + graph → `CheckerFinding` |
| 8 | Taint | `BackwardTaintEngine::run` | graph + facts → `SinkFinding` per sink argument |
| 9 | Locate and dedup | `runner` exact and shape gates | findings → `LocatedFinding` |
| 10 | Advisory | `advisory_from_checker`, `advisory_from_finding` | finding → `Advisory` (title, CWE, tier, tags) |
| 11 | Report policy | `policy::apply_with_profile_modes_counted` | advisories → surviving advisories + hidden counts |

Stage 3 is the important one conceptually: **there is no rule file.** What the
scanner knows arrives as data.

### One scan, end to end

```text
caller (CLI / MCP / LSP)
  |
  +- collect_files_with(root)
  |
  +- for each language group:
  |    build_spec_tables + bundle facts
  |    for each file:
  |        ProgramBuilder::add_file  ->  lower -> FunctionIR -> SSA
  |    scan_prepared(prepared, config, facts)
  |        ProgramSvfg::new_with_module_aliases
  |        check_all_with_telemetry           -> Vec<CheckerFinding>
  |        BackwardTaintEngine::run           -> Vec<SinkFinding>
  |        -> ScanResult
  |
  +- locate -> exact gate -> shape gate
  +- advisory_from_checker / advisory_from_finding
  +- apply_with_profile_modes_counted
  +- surviving advisories + hidden_by_tier + telemetry
```

The program graph is built **before** the non-dataflow checks so the
memory-safety checks reuse the same `ProgramSvfg` the taint engine will use,
instead of each building its own.

## Knowledge lanes and precedence

Facts arrive from three places and are merged in one direction, weakest first.

| Lane | Ships in | Trust | Can override |
| --- | --- | --- | --- |
| Built-in spec | `frensense-lang` | code, reviewed | — |
| Default pack | `frensense-packgen` → embedded `.frc` | generated, `--check`-gated | spec |
| Consumer bundle | user `.frc` | replay-gated facts, trust tier | both |

Bundle trust tiers filter what a bundle may install: a custom bundle may not
ship sanitizers at all, and a community bundle only class- and name-scoped
ones. That filter is applied once, in the runner
(`loaded.effective_learned_facts()`), so every consumer sees the same set.

## Finding identity and the dedup funnel

A finding's identity is `(function, rule, span.start)`, or
`(file, line, sink, source)` for taint flows. Two gates then collapse
structural duplicates before reporting:

```text
engine findings
  |
  +- reports_finding?   Vulnerable + dangerous slot + non-generic rule card
  |     no  -> counted: not-reportable (+ --explain record)
  |
  +- exact gate         (file, line, sink, source)
  |     duplicate -> counted: exact duplicate
  |
  +- shape gate         same hops, same fields, different SSA numbering
  |     duplicate -> keep the richest path only
  |
  +- Advisory
  |
  +- report policy      tier / profile / mode
        drop -> hidden_by_tier / below_confidence / below_severity
        keep -> reported
```

Every dropped finding is counted and surfaced in telemetry or in the report's
`suppressed` list, so a "no findings" scan is distinguishable from a "nothing
was inspected" scan.

## Algorithms

### Lowering and SSA

Lowering is per language provider, driven by a `LanguageSpec` that names the
tree-sitter node kinds for functions, calls, assignments and parameters. The
output is a `FunctionIR`: a control-flow graph of `BlockId`s, instructions over
`VarId`s, and per-variable metadata.

SSA construction inserts phi nodes at merge points where a variable has
distinct reaching definitions. It is budgeted: when the budget is exhausted the
IR is returned without phis and flagged `analysis_incomplete`, so the report
says the functions were analysed in a weaker form rather than silently
answering from a degraded IR.

```text
build(ir):
  for each block in reverse post-order:
      for each instruction:
          rename uses to the current reaching def
          record def in the current block's def set
      for each successor with multiple predecessors:
          insert phi for every variable live-in and defined in >1 predecessor
  if budget exhausted: mark analysis_incomplete, return best-effort IR
```

### Program graph construction

`ProgramSvfg` is the union of four analyses over the same IR set:

1. **Call graph** (`graph::callgraph`). Resolves each call site to internal
   targets, external names or nothing. Resolution follows import aliases, SSA
   alias chains (`dest = src`), receiver classes, function references, and
   higher-order parameters that are *called* somewhere (recorded as
   `(fn, slot)`, then call sites passing a function into such a slot become
   edges).
2. **Points-to** (`graph::steensgaard`). Steensgaard unification in two phases:
   the first solves the whole program, the second re-solves with
   call-site-sensitive flow so aliases do not collapse across unrelated
   callers.
3. **Heap model and memory SSA** (`graph::heap`). Stores and loads become
   first-class, so field- and index-sensitive flows (`$row[$col]`) can be
   followed.
4. **SVFG** (`graph::svfg`). Sparse value-flow edges from definitions to uses,
   intra- and interprocedural — the substrate the taint walk traverses.

The walk never re-derives predecessors by scanning instructions; it reads
`cross_edges` through a reverse index built once.

### Demand-driven backward taint

Taint is asked per **sink argument**, not per function.

```text
for each function f:
    guards[f] = GuardMap::build(f)
    for each instruction i in f:
        if i is a call and is_sink(i):
            for each argument slot a of i:
                if slot a is not a dangerous channel: skip
                walk(root = value of slot a)

walk(root):
    queue = [(root, use_block = site, ctx = 0)]
    while queue not empty:
        node = pop
        if node in visited: continue
        if sanitizer_stop(node) == Stop:     mark Sanitized; continue
        if node is a configured source:      mark Vulnerable(source = node); continue
        if guard_map proves the use dominated by a guard for this role:
                                             mark Sanitized; continue
        predecessors = local_edges(node) ++ cross_edges(node)
        enqueue(predecessors with context)
    if a vulnerable source was found:        emit Vulnerable
    elif stopped only at sanitizers/guards:  emit Sanitized
    elif no predecessor and no cut:          emit Unknown
```

The verdict lattice is `Vulnerable` / `Sanitized` / `Unknown` / `Clean`, and the
engine never collapses an unresolved walk into `Clean`. The four verdicts become
four different report outcomes; only `Vulnerable` on a dangerous slot is
reportable.

Two cost controls sit inside the walk:

- **Field demand.** If the root argument's own definition is a
  `LoadField`/`LoadElement`, the walk seeks that field only and ignores
  whole-container fill edges from an allocation.
- **Context depth.** The first run is context-insensitive; only functions on a
  candidate path are re-checked with one level of call-site context, encoded as
  `ctx` on each queued node.

### Guards and the value lattice

- **Guards** (`engine::guard`). A condition — an early return after a failed
  check, a comparison against a literal, a membership test — marks a value as
  validated on the branch where the check holds. Guards are not merely cut
  edges: they are attached to blocks with their dominator sets, so a guard only
  silences a use it actually dominates.
- **Values** (`analysis::value`). Integer constants are folded across `Assign`
  and `BinaryOp` chains (bounded hops) and numeric ranges are tracked through
  comparisons. Range guards such as `if i < arr.len()` therefore become
  *provable* rather than textual, and branches the lattice proves unreachable
  are not explored.

### Policy evaluation

A policy is a fact: `when_call` fires the question, `require` lists what must
hold, `scope` decides where it is evaluated (function or module), and an
optional `package` restricts it to files that import that package.

```text
check_program_scoped(irs, facts, pkg_scope):
    for each PolicyFact p:
        for each function f where p.scope applies and p.package matches f's imports:
            for each call site c in f matching p.when_call (last-segment, alias-resolved):
                evidence = []
                for requirement r in p.require:
                    if not requirement_holds(r, c, f):
                        evidence.push(describe(r, c, f))
                if evidence is empty and p.require is not empty:
                    emit finding (satisfied)
                else:
                    emit finding with unmet evidence
```

Requirements are checked structurally, not textually: a named-argument literal,
an argument the value lattice proves in range, a guard that dominates the
trigger. The finding carries the evidence — which requirement failed, on which
argument, with which value — so the observation names the call and the missing
flag instead of printing a generic "policy violation".

### Learned checks

Learned policy facts from a bundle are evaluated by two passes with different
semantics:

| Pass | Scope | Matching | Suppression |
| --- | --- | --- | --- |
| `checks::learned` | function | last path segment | any guard in the function |
| `checks::policy::check_program_scoped` | program | import-alias resolving | only a guard that dominates the trigger |

`check_all_with_registry_and_telemetry` reports the **union** of both, so a
fact can in principle be reported by one pass and suppressed by the other.
`learned_divergence` makes the disagreement observable under `FRENSENSE_DEBUG=checks`.

### Reporting policy and profiles

Reporting is the root crate's job, in `src/policy.rs`. Three questions are
answered there and nowhere else: which engine findings become advisories
(`reports_finding`), which advisories survive the floor
(`apply_with_profile_modes_counted`), and what the scan claims to have covered
(`Coverage`).

A finding's **tier** and the active **profile** decide reportability:

| Tier | Meaning | Minimum profile |
| --- | --- | --- |
| `Stable` | benchmarked, high confidence | `default` |
| `Beta` | medium confidence | `recommended` |
| `Experimental` | low confidence or unbenchmarked | `strict` |
| `Hygiene` | true statement, often not a vulnerability | `strict`, or `--hygiene` |

On top of tiers there are two **output modes**, and this is where policy
separates from the default scan:

```text
for each advisory a:
    if a has tag "policy":   tier_allowed = enable_policy      # --policy only
    elif enable_hygiene:     tier_allowed = (a.tier == Hygiene)
    else:                    tier_allowed = profile.includes_tier(a.tier)
```

An advisory tagged `"policy"` is reported **only** under `--policy`; the
tier/profile ladder does not apply to it. That is deliberate — policy findings
answer "does this repository follow its own rules", not "is this code
exploitable" — and it means a default scan does not report policy findings even
when their tier is `Stable`.

## Cost model and telemetry

Every phase is timed (`PhaseTiming`): `graph`, `checks`, `taint`, `total`. The
engine also samples the slowest functions, cap hits (degraded SSA, walk budget,
path length), per-check run counts and findings, and input accounting
(submitted / analysed / failed). The rule for any safety cap is that it must
surface as telemetry rather than as silent truncation, which is why
`analysis_incomplete` and `Coverage` are report fields rather than log lines.

The expensive part is `taint`, and inside it the per-sink-argument walk. That is
what the two-phase context strategy and the reverse-index caching are for.

## Where the engine is weaker than it looks

See [the current limits](/architecture/#what-it-does-not-do-yet), and
[docs/LIMITATIONS.md](https://github.com/Friehub/Frensense-v2/blob/main/docs/LIMITATIONS.md)
for the full list. The short version: top-level code outside a function is not
analysed, types are not resolved, string constants are not folded, and a
library call with no model passes taint through.

## For maintainers

This page documents the design as it stands. The keep-in-sync companion — the
measured duplicate-logic census, the open gaps and the issue that tracks each one
— lives in the repository at
[`docs/ENGINE_DESIGN.md`](https://github.com/Friehub/Frensense-v2/blob/main/docs/ENGINE_DESIGN.md),
tracked on the
[engine project board](https://github.com/orgs/Friehub/projects/2).
