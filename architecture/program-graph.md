---
url: https://frensense.friehub.cloud/architecture/program-graph.md
---
# The program graph

Every file is lowered to a small IR, and all analysis runs on the program graph
built from that IR. The graph is the union of several analyses over one IR:

* **Def-use chains** resolve where every value is produced and consumed.
* **Call graph** drives interprocedural reachability and summaries.
* **Points-to** is Steensgaard-based with two-phase constraint solving; the
  second phase adds call-site-sensitive flow for sharper alias answers.
* **Heap model + memory SSA** model stores and loads so field-sensitive and
  index-sensitive flows (e.g. `$row[$col]`) participate in analysis.
* **SVFG** (Sparse Value-Flow Graph) connects value definitions to their uses
  across procedures. This is what the backward taint walk follows.

The graph is sparse on purpose. A taint query starts at one sink argument and
walks backward, so the engine never has to solve the whole program at once.

## The graph a scan walks

One graph has two edge sets:

* **Local edges** stay inside one function. They follow SSA definitions,
  memory state, field accesses and C buffer builtins.
* **Cross edges** join two functions. They are the call argument edge, the
  return edge, the method receiver edge, the field store-to-load edge across a
  call boundary, and the captured variable edge of a closure.

The backward walk skips one more kind. When a callee summary is complete, the
pass-through edge it replaced is removed from the walk. That edge stays in the
graph, marked, so a reader can see what the summary stood in for.

## The exported graph

The engine can write the graph to a file. Two artifacts share one header
format:

| artifact | scope | magic | schema |
|---|---|---|---|
| `SvfgArtifact` | one function | `FSVFG\0` | `svfg/v1` |
| `ProgramArtifact` | whole program | `FPGMG\0` | `svfg/v1` |

Both carry `SVFG_SCHEMA_VERSION` and `IR_FINGERPRINT`. A decoder rejects the
wrong magic, a newer schema, or a graph built from a different IR, by name.

`ProgramArtifact` holds:

* `functions[]`: name, source file, a signature hash, the node range, the taint
  summary (`param_taints_return`, `partial`), and every call site with its
  callee list and whether it resolved.
* `nodes[]`: function index, block, instruction, variable, node kind and source
  span.
* `edges[]`: `from`, `to` and a typed class.
* `suppressed_edges_excluded`: says the walker skips `Suppressed` edges.

Edge classes:

| class | joins |
|---|---|
| `DefUse` | SSA definition to use, in one function |
| `IntraInstr` | operand to definition, in one instruction |
| `Mem` | memory state before to after |
| `Heap` | field store to field load, in one function |
| `BufferBuiltin` | C buffer builtin that mutates its argument |
| `ParamIn` | call argument to formal parameter |
| `ParamOut` | formal return to the call destination |
| `Receiver` | method receiver to receiver parameter |
| `HeapCross` | field store to field load, across a call boundary |
| `Closure` | captured free variable to its defining scope |
| `Suppressed` | pass-through edge a complete summary replaced |

The export is deterministic: functions sorted by name, nodes by
`(block, instruction, variable)`, edges by `(from, to, class)`. Two runs on the
same input give the same bytes.

The engine exposes the export as a library call
(`ProgramSvfg::to_program_artifact`). The CLI does not write an artifact yet.

## What it costs

Measured on a release build, Linux x86-64, one directory per row:

| source | functions | nodes | edges | export | artifact | scan |
|---|---|---|---|---|---|---|
| `frensense-engine/src/graph/svfg` | 130 | 7 606 | 9 391 | 9-13 ms | 377 KB | — |
| `src` | 944 | 43 582 | — | 118 ms | 2.15 MiB | 1.2-1.9 s |
| `frensense-engine/src` | 2 883 | 132 511 | 167 211 | 134-279 ms | 6.58 MiB | 4.9-5.1 s |

Encoding costs 13-21 ms and decoding 25-29 ms at the largest size. Export is
linear in nodes plus edges, at about 22 bytes per record in memory.

The whole-program graph is not free. On a 130 000-node program the file is
6.6 MiB and the export is about 5% of the scan. Budget for it before you write
one artifact per scan in CI.

## Branch sharpening

Guards are not just cut-edges. Inside `if x < 10 { ... }` the value lattice
knows `x ∈ [.., 9]`; inside the else-branch it knows the negation. This makes
range guards (`if i < arr.len()`) *provably* dominate sinks instead of being
matched textually.

## What the graph does not model yet

These are open issues, not plans. Each one is a construct where tainted data
reaches a sink and the engine stays silent:

* **Element taint through `map` and `filter`.** The call returns a new array,
  and the heap model does not copy element contents from the receiver
  ([#107](https://github.com/Friehub/Frensense-v2/issues/107)).
* **Inline callback arguments.** The argument slot is kept now, so an arrow or
  function expression reaches the callback. A callback forwarded through a
  project's own parameter (`each(xs, cb)`) is still missed
  ([#94](https://github.com/Friehub/Frensense-v2/issues/94),
  [#118](https://github.com/Friehub/Frensense-v2/issues/118)).
* **Callbacks a library invokes.** `Promise.then`, `Promise.all`,
  `Thread(target=...)` ([#111](https://github.com/Friehub/Frensense-v2/issues/111),
  [#202](https://github.com/Friehub/Frensense-v2/issues/202)).
* **Field writes across method calls** ([#199](https://github.com/Friehub/Frensense-v2/issues/199)).
* **Module-level variables** are not linked across functions
  ([#198](https://github.com/Friehub/Frensense-v2/issues/198)).
* **Generators** lose the value at `yield`
  ([#200](https://github.com/Friehub/Frensense-v2/issues/200)).
* **Raised exceptions** lose the data they carry
  ([#201](https://github.com/Friehub/Frensense-v2/issues/201)).
* **Event channels**: `emit` to a listener, a Go channel send to receive
  ([#128](https://github.com/Friehub/Frensense-v2/issues/128),
  [#129](https://github.com/Friehub/Frensense-v2/issues/129)).

The artifact itself has open work too:

* **No graph cache.** Every scan rebuilds the graph
  ([#262](https://github.com/Friehub/Frensense-v2/issues/262)).
* **No graph diff.** There is no way to compare two artifacts and classify the
  finding delta ([#261](https://github.com/Friehub/Frensense-v2/issues/261)).
* **Mixed wire widths.** The IR serializes `usize` IDs where the `svfg/v1`
  schema declares `u32`
  ([#283](https://github.com/Friehub/Frensense-v2/issues/283)).
* **Umbrella:** [versioned program-graph artifacts](https://github.com/Friehub/Frensense-v2/issues/258)
  and [known program-graph gaps](https://github.com/Friehub/Frensense-v2/issues/204).

## Reading the graph

```rust
use frensense_engine::graph::svfg::Svfg;

// Walk one function's nodes and their typed successors.
for node in svfg.nodes() {
    for succ in svfg.successors(&node.key) {
        let class = svfg.edge_class(&node.key, &succ);
        // ...
    }
}
```

`ProgramSvfg::cross_edges` is the interprocedural edge list, and
`ProgramSvfg::to_program_artifact` writes both edge sets in one file.
