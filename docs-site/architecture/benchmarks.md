---
title: Benchmarks
description: How Frensense is scored, the current OWASP Benchmark for Python record, and how to reproduce it.
---

<!--@include: ../../docs/BENCHMARKING.md-->

## Real repositories

Corpus benchmarks measure what the engine was taught. The real-repository
suite measures what it does to code nobody wrote for it: pinned commits of
open-source projects, scanned through the release CLI exactly as a user would
run it. Each entry pins a commit, so a run is reproducible
(`python3 frensense-bench/run.py --suite real-repos --prepare --run`).

| project | language | files | wall | peak RSS | findings |
|---|---|---|---|---|---|
| flask | python | 24 | 0.4 s | 27 MB | 1 |
| express | javascript | 6 | 0.2 s | 21 MB | 0 |
| zlib | c | 69 | 3 s | 98 MB | 0 |
| axum | rust | 307 | 5 s | 99 MB | 3 |
| gin | go | 92 | 2.6 s | 69 MB | 3 |

Every finding is triaged against the source before it counts as a defect, and
the rule that produced it is either fixed or documented under
[Known precision limits](/architecture/checkers#known-precision-limits). The
first run of this suite is what turned three engine defects into reproducers:
an allocation inside a short circuit (`if (fd == -1 || (path = malloc(..)) ==
0) return;`) was lowered as if it always ran, so zlib's `gzdopen` and
`log_recover` read as leaks; a `realloc` failure path read as a double free;
and the authorization check treated a method's receiver as its lookup key, so
a Go slice accessor and a Rust iterator search read as unscoped object loads.

### Knowledge or mechanism?

Every false positive is one of two things, and the difference decides where the
fix goes. **A knowledge gap** is a fact the vocabulary states wrongly or not at
all: the engine was right about the shape and wrong about the language. **A
mechanism gap** is a fact no data could express, because the analysis has no
place to put it.

| finding | class | where the fix went |
|---|---|---|
| zlib: `argv` to `fopen`/`strcpy` (9) | knowledge | pack + C spec: `argv` is the invocation, not remote input |
| gin: `Render`/`redirectRequest` to `Redirect` (3) | knowledge | Go slots: `http.Redirect` arms its URL (2), not the writer (0) |
| gin: `Render` to `ExecuteTemplate` (1) | knowledge | Go slots: the template name is slot 1 |
| express: `setPrototypeOf(req, req.app.request)` (2) | mechanism | new `HintKind::BenignMember` fact: a read of framework plumbing stops carrying the caller's data |
| gin: `c.Param` to `Open` (2) | neither | the library implements the sink; see the precision limits |
| zlib: allocation inside `\|\|` (3) | mechanism | short-circuit operands lower to branches |
| gin/axum: receiver-as-key authorisation (2) | mechanism | lookup keys come from arguments only |

Run the suite with `--only <name>` to re-measure one project after a change:
`python3 frensense-bench/run.py --suite real-repos --run --only zlib`.
