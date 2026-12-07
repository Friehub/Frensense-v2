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
| flask | python | 24 | 0.4 s | 28 MB | 1 |
| express | javascript | 6 | 0.1 s | 21 MB | 2 |
| zlib | c | 69 | 3.5 s | 95 MB | 9 |
| axum | rust | 307 | 7 s | 99 MB | 3 |
| gin | go | 92 | 2 s | 69 MB | 6 |

Every finding is triaged against the source before it counts as a defect, and
the rule that produced it is either fixed or documented under
[Known precision limits](/architecture/checkers#known-precision-limits). The
first run of this suite is what turned three engine defects into reproducers:
an allocation inside a short circuit (`if (fd == -1 || (path = malloc(..)) ==
0) return;`) was lowered as if it always ran, so zlib's `gzdopen` and
`log_recover` read as leaks; a `realloc` failure path read as a double free;
and the authorization check treated a method's receiver as its lookup key, so
a Go slice accessor and a Rust iterator search read as unscoped object loads.
