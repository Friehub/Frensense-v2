---
title: Overview
description: What Frensense is, what it scans, and where to go next.
---

<script setup>
import { useData } from 'vitepress'

const { theme } = useData()
</script>

# Frensense overview

Frensense is a deterministic static analyser. It follows untrusted input from
where it enters your program to the dangerous call it reaches, then reports the
full path with a file and line for every step. You can read the finding and
judge it yourself.

It ships as one binary with three surfaces. `frensense` scans a project,
`frensense mcp` lets an AI coding agent check its own edits, and `frensense lsp`
puts the same findings in your editor. All three run the same engine.

::: warning Conservative by design
Frensense is young and deliberately quiet: it **misses real vulnerabilities**.
Published recall, per-class results and known gaps live in the
[benchmark record](/architecture/benchmarks). A scan with no findings means
"nothing found", not "nothing there".
:::

## Start here

| I want to... | Go to |
| --- | --- |
| Scan a project once | [Install](/guide/installation), then [Your first scan](/guide/first-scan) |
| Fail a pull request on new findings | [CI and agent gating](/guide/github-actions) |
| Let an AI coding agent check its own changes | [AI agents (MCP)](/guide/mcp) |
| See findings in my editor | [Editors (LSP)](/guide/lsp) |
| Look up a flag or an exit code | [CLI reference](/guide/cli) |
| Use the language knowledge in my own Rust project | [Language crate](/guide/library) |
| Add knowledge about my framework | [Bundles](/bundles), then [How teaching works](/guide/teachability) |

## What it scans

| Language | File extensions |
| --- | --- |
| TypeScript | `.ts` `.tsx` `.mts` `.cts` |
| JavaScript | `.js` `.jsx` `.mjs` `.cjs` |
| Python | `.py` `.pyi` `.pyw` |
| Go | `.go` |
| Rust | `.rs` |
| C | `.c` `.h` |
| Vue | `.vue` single-file components (early support) |

C++ is not supported. Files in other languages are skipped.

## What it reports

Every built-in rule has a stable id and a CWE number. See
[Built-in rules](/rules) for the full list per language. Run
`frensense explain` to list them from the CLI, or `frensense explain <rule-id>`
for the explanation and fix advice of one.

- **Taint flows (`taint.*`):** untrusted input reaching a dangerous call.
  These include SQL, NoSQL, command, code, template, LDAP and XPath injection,
  path traversal, SSRF, open redirect, XSS, unsafe deserialization, XXE,
  prototype pollution and regular-expression denial of service.
- **Checks (`check.*`):** problems that do not need a source, such as weak
  hashes and ciphers, missing cookie flags, insecure transport, and the
  memory-safety checks (use after free, double free, out-of-bounds access,
  integer overflow in an allocation size, memory leaks).

A rule existing does not mean it works on every framework. Detection depends
on the engine knowing the framework's sources and sinks, which is what
[bundles](/bundles) add.

## How a finding is produced

1. Each file is parsed and lowered to a small intermediate form.
2. The engine builds a graph of how values move between variables, functions
   and objects across the whole project.
3. For each dangerous call it asks one question: can a value from an untrusted
   source reach this argument without passing a sanitizer or a guard?
4. If it can, you get a finding with the path. If the engine cannot tell (for
   example, the value comes from code it cannot see), it stays quiet rather
   than guessing. `frensense --explain` lists those silent spots.

The same input always produces the same output. There is no model, no network
call and no sampling in the scan. See [Architecture](/architecture/) for the
details.

## Status

Frensense is at version <span class="frensense-version">v{{ theme.version }}</span>. The
documentation for the earlier 1.x line is kept at [/v1/](/v1/). Version 2 is a
rebuild of the engine.

<llm-only>

## Summary for assistants

Frensense (`frensense` on crates.io, `@friehub/frensense` on npm) is a
GPL-3.0 deterministic dataflow scanner for TypeScript, JavaScript, Python, Go,
Rust, C and Vue files. It reports taint paths from untrusted sources to
dangerous calls. It is not a replacement for a full SAST suite: detection
coverage is limited (see /architecture/benchmarks), so describe results as
"findings" and a no-findings scan as "nothing found". Never describe a scan as
"clean" or the code as "safe": the report itself makes no such claim.

Useful for: CI gates (`frensense . --compare-baseline baseline.json`), scanning
an unfamiliar repository, checking an AI agent's own edits through MCP
(`frensense mcp`; tools `frensense_audit`, `frensense_scan_file`,
`frensense_diff`), and editor diagnostics (`frensense lsp`).

Install: `cargo install frensense` or `npm install -g @friehub/frensense`.
One binary, three surfaces; there is no separate MCP or LSP package.

</llm-only>
