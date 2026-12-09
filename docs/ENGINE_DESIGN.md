# Frensense engine — design, algorithms, and debt map

> Scope: this document describes the analysis engine as it is built at
> `main` @ `0b5f66d`, and records the measured duplication census for that
> same tree. It is the project-management reference for the engine work:
> what exists, how it works, what is duplicated, and what is missing.
> Companion documents: [`ENGINE_MAINTAINERS_GUIDE.md`](ENGINE_MAINTAINERS_GUIDE.md)
> (how to change the engine), [`../AGENTS.md`](../AGENTS.md) (hard rules),
> [`LIMITATIONS.md`](LIMITATIONS.md) (user-visible limits).
>
> The work this review produced is tracked in the tracking issue **#252** and
> the milestone *Engine: design baseline & duplication debt*; §7 maps each gap
> to its issue.

## 1. Summary

Frensense is a compiler first and a checker second. Source text is parsed by a
per-language provider, lowered to a small IR, run through SSA and a set of
whole-program graphs, and then queried by detectors that ask "can untrusted
data reach this operation?" The engine never matches source text; every
detection is a query over the program graph or over the lowered IR.

Three surfaces share one engine and one finding identity:

| Surface | Entry | Audience |
| --- | --- | --- |
| CLI / CI | `frensense [path]` | humans, pipelines |
| MCP | `frensense mcp` | AI agents |
| LSP | `frensense lsp` | editors |

The engine is deliberately split into five crates so that *knowledge* (what a
framework's source, sink, sanitizer or policy is) stays out of *mechanism*
(how to look at a program):

| Crate | Role | ~LOC (non-test `.rs`) |
| --- | --- | --- |
| `frensense-lang` | language specs, rule/severity vocabulary, rule cards | 10 064 |
| `frensense-engine` | IR, graphs, analyses, detectors, scan API | 39 835 |
| `frensense-bundler` | corpus bundle format, extraction, replay gate, lint | 14 859 |
| `frensense-packgen` | generates the shipped default pack from curated vocabularies | 5 387 |
| `frensense-devtools` | developer binaries (e2e probes) | 640 |
| `frensense` (root `src/`) | CLI, MCP, LSP, reporting policy, advisory rendering | 14 918 |

The root crate is the *consumer*: the engine emits verdicts, the root crate
decides what becomes a reported advisory.

## 2. The pipeline at a glance

Eleven stages, in execution order. The right column names the code that
performs each stage; a change to a stage's contract is a change to everything
downstream of it.

| # | Stage | Code | In → out |
| --- | --- | --- | --- |
| 1 | Collect | `engine::files::collect_files_with` | path → supported/unsupported files, exclusions |
| 2 | Group | `runner::run_observed` (language family grouping) | files → groups scanned independently |
| 3 | Build knowledge | `build_spec_tables` + `apply_language_entries` + `bundle_scopes::apply` | spec → `TaintConfig` + `FactTable` |
| 4 | Lower | `scan::ProgramBuilder::add_file` / `harness` | source + spec → `FunctionIR` |
| 5 | SSA | `ir::ssa::SSABuilder::build` | `FunctionIR` → SSA (phi at merges) |
| 6 | Program graph | `analysis::forward::ProgramSvfg::new_with_module_aliases` | IRs → callgraph, heap, SVFG |
| 7 | Non-dataflow checks | `checks::check_all_with_telemetry` | IRs + graph → `CheckerFinding` |
| 8 | Taint | `BackwardTaintEngine::run` | graph + facts → `SinkFinding` per sink argument |
| 9 | Locate & dedup | `runner` exact + shape gates | findings → `LocatedFinding` |
| 10 | Advisory | `advisory_from_checker`, `advisory_from_finding` | finding → `Advisory` (title, CWE, tier, tags) |
| 11 | Report policy | `policy::apply_with_profile_modes_counted` | advisories → surviving advisories + hidden counts |

Stage 3 is the important one conceptually: **there is no rule file.** What the
scanner knows arrives as data, in a fixed precedence order (§3.3).

## 3. Architecture

### 3.1 Crate and module layering

Each layer may only depend on the ones above it. This is enforced by review,
by `api/*.txt` snapshots, and by the engine's own contributor contract
(`frensense-engine/AGENTS.md` §2).

```mermaid
graph TD
    subgraph consumers
        CLI["frensense (CLI)"]
        MCP["frensense mcp"]
        LSP["frensense lsp"]
        BUNDLER["frensense-bundler replay gate"]
    end

    subgraph engine["frensense-engine"]
        SCAN["scan<br/>stable query API"]
        HARNESS["harness<br/>source text → graph"]
        CHECKS["checks<br/>non-dataflow detectors"]
        ANALYSIS["analysis<br/>backward taint, forward, value"]
        GRAPH["graph<br/>callgraph, heap, SVFG"]
        IR["ir<br/>FunctionIR, lowering, SSA"]
        TELEM["telemetry"]
    end

    LANG["frensense-lang<br/>specs, severity, rule cards"]
    PACK["frensense-packgen<br/>shipped vocabularies"]
    FRAG["default pack (.frc)<br/>embedded"]
    BUNDLE["consumer .frc bundle"]

    CLI --> SCAN
    MCP --> SCAN
    LSP --> SCAN
    BUNDLER --> SCAN
    CLI --> LANG
    BUNDLER --> LANG
    SCAN --> HARNESS
    SCAN --> CHECKS
    SCAN --> ANALYSIS
    CHECKS --> ANALYSIS
    CHECKS --> IR
    ANALYSIS --> GRAPH
    GRAPH --> IR
    HARNESS --> IR
    HARNESS --> LANG
    SCAN --> LANG
    PACK --> FRAG
    FRAG --> SCAN
    BUNDLE --> SCAN
```

Two rules carry most of the design's weight:

- **`ir` is pure data.** It knows nothing about taint, sources, sinks or
  security vocabulary. A lowering change can therefore never encode a
  finding.
- **`checks` holds mechanism, not knowledge.** Built-in checks are
  bootstrapping oracles ("how to look"); what *concludes* a violation is a
  fact in the `FactTable`.

### 3.2 One scan, end to end

```mermaid
sequenceDiagram
    participant U as caller (CLI/MCP/LSP)
    participant R as runner
    participant B as ProgramBuilder
    participant S as scan_prepared
    participant C as checks
    participant T as BackwardTaintEngine
    participant P as policy (report)

    U->>R: run(root)
    R->>R: collect_files_with(root)
    loop per language group
        R->>R: build_spec_tables + bundle facts
        loop per file
            R->>B: add_file(path, src, ext, facts)
            B->>B: lower → FunctionIR → SSA
        end
        R->>S: scan_prepared(prepared, config, facts)
        S->>S: ProgramSvfg::new_with_module_aliases
        S->>C: check_all_with_telemetry(irs, facts, prog, pkg_scope)
        C-->>S: Vec<CheckerFinding>
        S->>T: run()
        T-->>S: Vec<SinkFinding>
        S-->>R: ScanResult
    end
    R->>R: locate → exact gate → shape gate
    R->>R: advisory_from_checker / advisory_from_finding
    R->>P: apply_with_profile_modes_counted(advisories, …)
    P-->>U: surviving advisories + hidden_by_tier + telemetry
```

Note the ordering choice in `scan_prepared`: the program graph is built
**before** the non-dataflow checks, so the memory-safety checks can reuse the
same `ProgramSvfg` the taint engine will use, rather than each building its own.
The taint engine then takes the same `&prog`.

### 3.3 Knowledge lanes and precedence

Facts arrive from three places and are merged in one direction, weakest first:

```mermaid
graph LR
    SPEC["language spec<br/>(Prov: Spec)"] --> PACK["shipped default pack<br/>(Prov: Spec)"]
    PACK --> BUNDLE["consumer .frc bundle<br/>(Prov: Learned / Authored)"]
    BUNDLE --> TABLE["FactTable<br/>+ TaintConfig"]
    TABLE --> DETECT["detectors"]
```

| Lane | Ships in | Trust | Can override |
| --- | --- | --- | --- |
| Built-in spec | `frensense-lang` | code, reviewed | — |
| Default pack | `frensense-packgen` → embedded `.frc` | code, generated, `--check`-gated | spec |
| Consumer bundle | user `.frc` | replay-gated facts, trust tier | both |

Bundle trust tiers filter what a bundle may install: a custom bundle may not
ship sanitizers at all, a community bundle only class- and name-scoped ones.
That filter is applied once, in the runner (`loaded.effective_learned_facts()`),
so every consumer sees the same set.

### 3.4 Finding identity and the dedup funnel

A finding's identity is `(function, rule, span.start)`, or
`(file, line, sink, source)` for taint flows. Two gates then collapse
structural duplicates before reporting:

```mermaid
flowchart TD
    A["engine findings"] --> B{"reports_finding?<br/>Vulnerable + dangerous slot<br/>+ non-generic rule card"}
    B -- no --> X["counted: not-reportable<br/>(+ --explain record)"]
    B -- yes --> C{"exact gate<br/>(file, line, sink, source)"}
    C -- dup --> Y["counted: exact duplicate"]
    C -- new --> D{"shape gate<br/>same hops, same fields,<br/>different SSA numbering"}
    D -- dup --> Z["keep richest path only"]
    D -- new --> E["Advisory"]
    E --> F{"report policy<br/>tier / profile / mode"}
    F -- drop --> W["hidden_by_tier / below_confidence<br/>/ below_severity"]
    F -- keep --> G["reported"]
```

Every dropped finding is counted and surfaced in telemetry or in the report's
`suppressed` list. A "no findings" scan is therefore distinguishable from a
"nothing was inspected" scan (see `policy::Coverage`).

## 4. The algorithms

### 4.1 Lowering and SSA

Lowering is per language provider, driven by a `LanguageSpec` that names the
tree-sitter node kinds for functions, calls, assignments, parameters and so on.
The engine itself contains no language knowledge. The output is a
`FunctionIR`: a control-flow graph of `BlockId`s, instructions over `VarId`s,
and per-variable metadata (source name, byte range, declared-ness).

SSA construction inserts phi nodes at merge points where a variable has
distinct reaching definitions. It is budgeted: when the budget is exhausted the
IR is returned without phis and flagged `analysis_incomplete`, so the report
says "these functions were analysed in a weaker form" instead of silently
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

### 4.2 Program graph construction

`ProgramSvfg` is the union of four analyses over the same IR set:

1. **Call graph** (`graph::callgraph`). Resolves each call site to internal
   targets, external names or nothing. Resolution follows import aliases,
   SSA alias chains (`dest = src`), receiver classes (`new C()`), function
   references (a variable whose source name is a program function), and
   higher-order parameters that are *called* somewhere (two-step treatment:
   `called_parameters` records `(fn, slot)`, then call sites passing a
   function to such a slot become edges).
2. **Points-to** (`graph::steensgaard`). Steensgaard unification, two phases:
   the first solves the whole program, the second re-solves with
   call-site-sensitive flow so aliases do not collapse across unrelated
   callers.
3. **Heap model + memory SSA** (`graph::heap`). Stores and loads become
   first-class, so field- and index-sensitive flows (`$row[$col]`) can be
   followed.
4. **SVFG** (`graph::svfg`). Sparse value-flow edges from definitions to uses,
   intra- and interprocedural, which is the substrate the taint walk traverses.

The taint walk never re-derives predecessors by scanning instructions; it
reads `cross_edges`, and the engine builds a reverse index once
(`ensure_reverse_index`) so the backward walk is a graph traversal, not a search.

### 4.3 Demand-driven backward taint

Taint is asked per **sink argument**, not per function. This is the core
algorithm.

```text
for each function f:
    guards[f] = GuardMap::build(f)          # guards + dominator relation
    for each instruction i in f:
        if i is a call and is_sink(i):       # sink_gate
            for each argument slot a of i:
                if slot a is not a dangerous channel: skip
                walk(root = value of slot a)

walk(root):
    queue = [(root, use_block=site, ctx=0)]
    while queue not empty:
        node = pop
        if node in visited: continue
        if sanitizer_stop(node) == Stop:     # sanitizer_cut
            mark Sanitized; continue
        if node is a configured source:
            mark Vulnerable(source=node); continue
        if guard_map proves the use dominated by a guard for this role:
            mark Sanitized; continue
        predecessors = local_edges(node) ++ cross_edges(node)   # reverse index
        enqueue(predecessors with context)
    if a vulnerable source was found: emit Vulnerable
    elif walk stopped only at sanitizers/guards: emit Sanitized
    elif no predecessor and no cut: emit Unknown
```

The verdict lattice is `Vulnerable` / `Sanitized` / `Unknown` / `Clean`, and
the engine is required never to collapse an unresolved walk into `Clean`. The
four verdicts become four different report outcomes (`reports_finding` only
promotes `Vulnerable` on a dangerous slot).

Two cost controls sit inside the walk:

- **Field demand.** If the root argument's own definition is a
  `LoadField`/`LoadElement`, the walk seeks that field only and ignores
  whole-container fill edges from an allocation.
- **Context depth.** The first run is context-insensitive; only functions on a
  candidate path are re-checked with one level of call-site context, encoded
  as `ctx: u32` on each queued node.

The walk's parent recording is deliberately first-wins (`record_parent`):
`visited` is keyed by (node, block, field, context), so a later arrival
overwriting the parent chains nodes into cycles and turns path reconstruction
into a ~98 000-step report. This is documented in the code because it is a
regression that already happened once.

### 4.4 Guards and the value lattice

Two pieces of reasoning sharpen the graph:

- **Guards** (`engine::guard`). A condition — early return after a failed
  check, a comparison against a literal, a membership test — marks a value as
  validated on the branch where the check holds. Guards are not merely
  "cut edges": they are attached to blocks with their dominator sets, so a
  guard only silences a use it actually dominates.
- **Values** (`analysis::value`). Integer constants are folded across
  `Assign` and `BinaryOp` chains (bounded hops), and numeric ranges are
  tracked through comparisons. Two uses: range guards (`if i < arr.len()`)
  become *provable* rather than textual, and branches the lattice proves
  unreachable are not explored.

### 4.5 Policy evaluation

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
trigger. The finding carries the evidence (which requirement failed, on which
argument, with which value) so the rendered observation can name the call and
the missing flag rather than printing a generic "policy violation".

### 4.6 Learned checks — two evaluators

This is the one place where the engine knowingly runs the same facts twice:

- `checks::learned` — function-scoped, last-segment matching, any guard in the
  function suppresses the finding.
- `checks::policy::check_program_scoped` — program-scoped, import-alias
  resolving, the guard must *dominate* the trigger.

`check_all_with_registry_and_telemetry` reports the **union** of both. Because
the two disagree in both directions, the union silently widens or narrows.
`learned_divergence` exists to make the disagreement observable under
`FRENSdbg_CHECKS`, but it changes no result. §6.3 lists this as the largest
conceptual duplicate in the codebase.

### 4.7 Reporting policy — and the policy/severity separation

Reporting is the root crate's job, in `src/policy.rs`. Three questions are
answered there and nowhere else: which engine findings become advisories
(`reports_finding`), which advisories survive the floor
(`apply_with_profile_modes_counted`), and what the scan claims to have
covered (`Coverage`).

A finding's **tier** (`RuleTier`) and the active **profile** (`Profile`)
decide reportability:

| Tier | Meaning | Minimum profile |
| --- | --- | --- |
| `Stable` | benchmarked, high confidence | `default` |
| `Beta` | medium confidence | `recommended` |
| `Experimental` | low confidence / unbenchmarked | `strict` |
| `Hygiene` | true statement, often not a vulnerability | `strict` (or `--hygiene`) |

On top of tiers there are two **output modes**, and this is where policy
separated from the default scan:

```text
for each advisory a:
    if a has tag "policy":        tier_allowed = enable_policy   # --policy only
    elif enable_hygiene:          tier_allowed = (a.tier == Hygiene)
    else:                         tier_allowed = profile.includes_tier(a.tier)
```

So an advisory tagged `"policy"` is reported **only** under `--policy`; the
tier/profile ladder does not apply to it. That is a deliberate separation —
policy findings answer "does this repository follow its own rules", not "is
this code exploitable" — but it has two consequences worth stating plainly:

1. A default scan does not report policy findings even when their tier is
   `Stable`.
2. The tag is the *only* thing that routes an advisory into that mode, and
   several rule families are tagged `"policy"` by
   `frensense_lang::severity::generic_rule_advisory` merely because the rule is
   absent from the language's rule registry — not because it is a
   repository policy. Those rules silently inherit the opt-in behaviour.

Measured consequence on the OWASP Python Benchmark (the suite the project
tracks): `main` reports TPR 52.4% / score 50.1%; a branch that routes the
`"policy"` tag through the mode gate reports TPR 31.4% / score 29.1%. The
difference is exactly two rule families (`weak_hash`, `cookie_secure_missing`)
that stop being emitted at all, not merely reclassified. The historical
numbers quoted in discussion (49% recorded, 31% published) come from different
artifacts: 49.3% TPR is `benchmark_scorecard.json` for 0.9.2 @ `a7dfb6d`, and
31% is the published `gh-pages` scorecard for 0.8.0 @ `c2e6ade`. They are not
the same measurement as the branch.

## 5. Cost model and telemetry

Every phase is timed and recorded (`PhaseTiming`): `graph`, `checks`, `taint`,
`total`. The engine also samples the slowest functions (`FunctionTiming`), the
cap hits (SSA degraded, walk budget, path length), per-check run counts and
findings, and input accounting (submitted / analysed / failed). The rule for
any safety cap is that it must surface as telemetry rather than as silent
truncation — which is why `analysis_incomplete` and `Coverage` exist as report
fields rather than as log lines.

The expensive part is `taint`, and inside it the per-sink-argument walk. That
is what the two-phase context strategy and the reverse-index caching are for.
Bundle-time (the bundler's replay gate) pays the same cost per candidate fact,
which is why a bundle's build time tracks the number of candidate facts times
the size of the family being re-scanned.

## 6. Duplicate logic — measured census

### 6.1 Method

`jscpd@5.4.3` over `frensense-engine/src`, minimum 60 tokens, minimum 6 lines,
at `main` @ `0b5f66d`:

```bash
npx -y jscpd@5.4.3 frensense-engine/src -k 60 -l 6 --reporters json --output /tmp/jscpd
```

Result: **179 exact clones, 2 492 duplicated lines** across 159 files. Filtering
to pairs where neither side is a test file: **28 clones, 316 duplicated lines**.
So the engine's *production* duplication is small (~0.8% of 39 835 non-test
lines); the visible number is dominated by test scaffolding, which is expected
and not worth chasing.

### 6.2 Production clones worth fixing

| Lines | Left | Right | What it is |
| --- | --- | --- | --- |
| 15 | `analysis/taint/facts/entries.rs` (`Policy` arm) | `entries.rs` (`PolicyScoped` arm) | same `PolicyFact` construction; the scoped variant adds one field |
| 13 | `ir/lowering/control_flow.rs` (if-lowering) | `control_flow.rs` (loop/switch-lowering) | `true_block/false_block/merge_block` + `Branch` terminator + two `add_edge` calls, repeated per control construct |
| 12 | `ir/lowering/control_flow.rs` | `control_flow.rs` | second copy of the same branch scaffolding |
| 11 | `checks/uaf/must_exec.rs` | `ir/control.rs` | same must-execute walk over terminators |
| 10 | `module_scope.rs` | `module_scope.rs` | same scope-resolution step at two entry points |
| 9 | `analysis/forward/edges.rs` | `edges.rs` | duplicated edge-construction branch |
| 9 | `checks/oob/mod.rs` | `checks/oob/mod.rs` | duplicated bounds-check classification |
| 9 + 9 | `scan.rs` | `scan.rs` | duplicated per-file accounting blocks |

The `Policy`/`PolicyScoped` pair is the cheapest real win: one `into_fact()`
on the entry enum removes the whole arm and makes the next fact field a
one-line change instead of a three-place edit.

### 6.3 Conceptual duplicates (higher cost than the line count)

1. **Two learned-check evaluators.** `checks::learned` and
   `checks::policy::check_program_scoped` consume the same
   `facts.learned_checks` with different semantics, and the driver reports the
   union (§4.6). This is duplication the code already documents as a hazard.
2. **Rule identity is declared in three places.** For one checker rule id the
   system keeps: the advisory template and tag in
   `LanguageSpec::known_rule_registry` (`frensense-lang`), the tier in
   `severity::checker_rule_tier` (a hardcoded `match`), and the title / why /
   fix / CWE in `rule_card::CHECK` (`frensense-lang::rule_card`). Three edits
   to change one rule, three chances to disagree. A rule missing from the
   registry falls back to `generic_rule_advisory`, which is also what stamps
   the `"policy"` tag (§4.7) — so this bookkeeping split is not cosmetic, it
   routes reporting.
3. **Two layers named "policy".** `frensense_engine::checks::policy` evaluates
   policy facts; `frensense::policy` decides reporting. Same word, unrelated
   jobs, adjacent stack frames. Renaming one (e.g. `report_policy`) would cost
   nothing and prevent a whole class of misreading.
4. **Fact-table construction duplicated.** `entries.rs` builds tables with a
   scan-based `upsert_by_provenance`, while `entries/batch.rs` builds them
   with `upsert_by_provenance_indexed` and its own index maps. Two
   implementations of "install these entries", differing only in how they
   maintain the dedup index.
5. **Duplicated SPDX header** at the top of
   `analysis/taint/engine/walk.rs` (the two-line license comment appears
   twice). Cosmetic, but it is the signature of a copy-paste merge.

### 6.4 Why this matters for the roadmap

Duplication in this codebase is not primarily a line-count problem; it is a
*semantic divergence* problem. Item 1 means one fact can produce two different
findings depending on which evaluator runs. Item 2 means one rule can be
`Stable` in one table and summarised generically in another. Item 3 is only
naming. The measured cost of a routing mistake is already visible: routing
`"policy"` through the mode gate cost 21 percentage points of TPR (§4.7).

## 7. What is missing

Grouped by the question a maintainer actually asks. Each item is tracked as a
GitHub issue on the project board; the numbers in brackets are the issue
numbers once created.

**Reporting and policy**

- A first-class distinction between "repository policy" and "rule that has no
  registry entry". Today both are tag `"policy"`, so the mode gate cannot tell
  them apart. **#246** (P0 — measured regression)
- A regression test that asserts the *reported* finding count of the shipped
  policy rules under the default profile, so a routing change cannot silently
  drop 95 true positives again. **part of #246**

**Knowledge bookkeeping**

- One declaration site per rule id (tier + advisory + card), instead of three.
  **#248** (P1)
- A generated cross-check that every card's CWE, the registry's tag and the
  tier `match` agree, run in CI next to `packgen --check`. **part of #248**

**The gate itself**

- `Quality Assurance (Rust)` is red on `main` @ `0b5f66d`, not only on
  feature branches: the clippy ratchet reports 13 (crate, lint) pairs above
  their committed baselines, mostly in `frensense-bundler`. A gate that is
  already red cannot signal a regression. **#255** (P0)

**Engine mechanism**

- One learned-check evaluator instead of two-into-a-union. **#247** (P1)
- `Policy`/`PolicyScoped` collapsed behind a single constructor. **#249** (P2)
- A shared "conditional region" helper in lowering, replacing the three
  copies of block/merge scaffolding. **#250** (P2)
- The reporting module renamed so it cannot be mistaken for policy
  evaluation. **#251** (P2)

**Documentation the repository does not actually contain**

- `frensense-engine/AGENTS.md` links `docs/ENGINE_MAINTAINERS_GUIDE.md` (the
  hotspot decomposition map), and root `AGENTS.md` links the same guide — but
  `**/*.md` in `.gitignore` keeps it out of the tree. The guide exists on the
  maintainer's disk and nowhere else, so every contributor follows a link to a
  file that is not in the clone. **#253**
- The same ignore rule is why this document needed an explicit negation in
  `.gitignore` to be committable; any future engine document needs one too.

**Documented analysis limits** (from `docs-site/architecture/index.md`, still
true at `main`)

- Top-level code outside a function is not analysed.
- Types are not resolved, so interface-to-implementation dispatch is missed.
- String constants are not folded, so `if x in ALLOWED` is not a guard.
- An unmodelled library call passes taint through, which can produce false
  positives.

## 8. Keeping this document true

Everything above is a claim about specific symbols. When one moves, this
document is wrong. Two cheap habits keep it honest:

1. Reference *symbol names*, not line numbers (this document does).
2. Re-run the census (§6.1) whenever `frensense-engine/src` gains a module,
   and update the table if the production clone count changes materially.

The document is deliberately not the user guide: what the scanner *does* for a
user belongs in `docs-site/`, and what it *cannot* do belongs in
`docs/LIMITATIONS.md`. This file is for the people changing the engine.
