---
url: https://frensense.friehub.cloud/guide/cli.md
description: Every frensense command, flag, output format and exit code.
---

# CLI reference

This page matches `frensense --help` for the current release. If your
installed version is older or newer, `frensense --help` is the final word.

## Commands

| Command | What it does |
| --- | --- |
| `frensense <path>` | Scan a file or folder and print findings. Use `.` for the current folder. With no arguments it prints the help text. |
| `frensense watch [path]` | Re-scan when files change and print only new findings. |
| `frensense explain [rule-id]` | Explain one rule (CWE, why, fix). With no id, list all rules. |
| `frensense mcp` | Run the MCP server for AI agents. See [AI agents](/guide/mcp). |
| `frensense lsp` | Run the editor server. See [Editors](/guide/lsp). |
| `frensense bundle [<corpus>] [out.frc]` | Compile labelled examples into a `.frc` bundle. `-c`/`-o` name the slots; the output defaults to `frensense-corpus.frc`. |
| `frensense bundle verify <corpus> <file.frc>` | Replay a built bundle through the consumer path. `--strict` treats warnings as failures too. |
| `frensense bundle info <file.frc>` | Show what a bundle contains (`--json` for machine output). `inspect` is an alias. |
| `frensense lint <corpus>` | Check corpus examples before they are bundled. |
| `frensense capabilities [--json] [--cwe <id>]` | Report what the engine can model: sinks, sources, sanitizers and CWEs. |
| `frensense probe <family-dir> [--json]` | Say why one corpus family does or does not teach, and end in one disposition. |

Everything is in the one binary. There is no separate MCP or LSP package.

### When a folder has the same name as a command

A path that exists wins over a subcommand name, so a repository containing a
`mcp/` or `watch/` folder can still be scanned with the bare word. Each mode has
a spelling that cannot be confused:

| To do this | Use |
| --- | --- |
| Start the MCP server | `frensense --mcp` |
| Watch a path | `frensense watch <path>` (the path makes it unambiguous) |
| Compile a bundle | `frensense bundle <corpus> [out.frc]` (or `-c <corpus> -o <out.frc>`) |
| Verify a bundle | `frensense bundle verify <corpus> <file.frc>` |
| Lint a corpus | `frensense lint <corpus>` |
| List all rules | `frensense --list-rules` |
| Explain one rule | `frensense --explain-rule <rule-id>` |

`frensense lsp` is always the server, because editors start it without a
terminal and a silent scan there would be a bug, not an ambiguity.

## Scan options

| Flag | Meaning |
| --- | --- |
| `-b`, `--bundle <file>` | Load a `.frc` [bundle](/bundles) for this scan. `--corpus-bundle` is an older spelling of the same flag. |
| `-l`, `--language <lang>` | Scan one language only: `angular`, `astro`, `c`, `go`, `javascript`, `python`, `rust`, `svelte`, `typescript`, `vue`. |
| `-s`, `--severity <level>` | Lowest severity to report: `critical`, `high`, `medium`, `warning`, `low` or `info`. Default `warning`, so `low` and `info` findings are hidden unless you ask. |
| `-p`, `--profile <name>` | `default`, `recommended` or `strict`. `strict` also reports hygiene rules such as function complexity. |
| `--hygiene` | Report hygiene rules (for example, function complexity) under any profile. |
| `--policy` | Report repository/corpus policy findings only. |
| `--max-complexity <n>` | Complexity ceiling before a function is reported (default 25). |
| `--diff-only` | Report only findings on lines changed since the last git commit. Changed files are still analysed whole, because a change can make an old line reachable. |
| `--include-dir <name>` | Scan a directory a default rule skips (`build`, `vendor`, `out`, `cache`, ...); repeatable or comma-separated. |
| `--no-default-excludes` | Scan everything: no directory, size (500 KB) or minified-file exclusions. |
| `--disable-rule <id>` | Suppress a rule id (repeatable or comma-separated); per bundle and rule. |
| `--only <id[,id]>` | Report only these rule ids (repeatable or comma-separated). |
| `--config <path>` | Project config file (default `.frensense.toml`; `[rules]` `disable`/`only`). |
| `--no-progress` | Turn off the live progress bar and its updates. |

::: warning `--hygiene` and `--policy` do not combine
Each asks for one half of the report, so passing both is a usage error (exit 2).
:::

## Output options

| Flag | Meaning |
| --- | --- |
| `-o`, `--output <file>` | Write the report to a file instead of printing it. |
| `-f`, `--format <fmt>` | `text`, `json`, `sarif` or `github`. |
| `--json` | One JSON object with an `advisories` list. Same as `--format json`. |
| `--sarif` | SARIF 2.1.0. Same as `--format sarif`. |
| `--github` | GitHub Actions annotation commands. Same as `--format github`. `--github-annotations` is an alias. |
| `--show-flows` | In text output, list each step from source to sink. (JSON and SARIF always include the path.) |
| `--show-suppressed` | Also list flows a bundle sanitizer fact silenced, naming the fact, family and class. |
| `--explain` | Also list sink arguments that produced no finding and why, the library calls the backward walk flowed through on the assumption that their result carries their arguments, the callees that matched no sink fact with their call counts, and a method call's receiver as `receiver` rather than a slot number (printed to stderr). The scan summary always shows the stages a scan went through; the same figures are in the JSON report under `analysis`. |
| `--explain-json <file>` | Write those silent sink arguments to a file as JSON. Implies `--explain`. |

### The JSON report

`--json` prints a single JSON object, not one object per line. The fields you
will most often use:

| Field | Meaning |
| --- | --- |
| `advisory_count` | Number of findings. |
| `advisories` | The findings. Each has `rule_id`, `severity`, `title`, `file_path`, `line`, `column`, `fingerprint` and `taint_steps`. |
| `analysis` | How far the scan got: `status` (`complete`, `partial` or `failed`), `coverage` (files found, analyzed, unsupported and failed; `sink_sites`; `files_without_sink_sites`; `unresolved_sites`) and `verdicts` (`vulnerable`, `sanitized`, `unknown`, `no_source`). There is no `clean` field: a scan can show what it inspected and what reached it, not that the code is safe. |
| `analysis_incomplete` | Reasons the scan may have missed things (unsupported or partly parsed files, safety limits). Check this before you read a no-findings result as reassuring. |
| `schema_version` | Version of this report format. |

## Gating options

| Flag | Meaning |
| --- | --- |
| `--strict` | Exit 1 if there is **any** finding. |
| `--emit-baseline <file>` | Save the current findings as a baseline. |
| `--compare-baseline <file>` | Exit 1 only if there are findings that are not in the baseline. |

::: warning Do not combine `--strict` with `--compare-baseline`
`--strict` fails on any finding, including ones already in the baseline, so the
pair fails every run. Use `--compare-baseline` on its own for a regression gate.
See [CI and agent gating](/guide/github-actions).
:::

## Exit codes

| Code | When |
| --- | --- |
| `0` | The scan finished. Findings do not change this unless you ask for it. |
| `1` | `--strict` and at least one finding; or `--compare-baseline` found a new finding; or an error such as an unreadable bundle file. |
| `2` | The command line was wrong (unknown flag, invalid severity, and so on). |

## Environment

| Variable | Meaning |
| --- | --- |
| `FRENSENSE_CORPUS_BUNDLE` | Default `.frc` bundle for the MCP and LSP servers. The CLI scan uses `-b` instead. |
| `FRENSENSE_LOG` | Print analysis logs to stderr and select how much: `FRENSENSE_LOG=debug`, `FRENSENSE_LOG=frensense_engine=trace`, or `1`/`true`/empty for `info`. `--trace` is the same as `FRENSENSE_LOG=info`. `RUST_LOG` is honoured when `FRENSENSE_LOG` is unset. |

A file named `frensense-corpus.frc` in the folder being scanned is loaded
automatically when no `-b` is given.

## Explaining a rule

Every finding carries a stable rule id (`taint.sql-injection`,
`check.weak-hash`, ...). `frensense explain <rule-id>` prints what it means:

```console
$ frensense explain taint.path-traversal
taint.path-traversal  Path traversal
  CWE:  CWE-22  https://cwe.mitre.org/data/definitions/22.html
  why:  Attacker-supplied path segments can reach files outside the intended directory.
  fix:  Resolve the path, then check it stays inside the allowed base directory; prefer fixed names.
```

Rules that came from a bundle describe themselves from the bundle's data. Pass
`-b` to explain or list them:

```console
$ frensense explain policy.redirect-challenge -b learned.frc
```

## Version and identity

`frensense --version` prints the version. `frensense --version --json` also
prints the bundle format the binary reads, the format and BLAKE3 checksum of the
built-in knowledge pack with the number of learned facts it carries, the fact
vocabulary fingerprint, and the report schema version.

## Bundle commands

`frensense bundle` compiles a corpus of labelled examples into a `.frc` bundle.
The corpus directory and the output path may be positional or named with
`-c`/`--corpus` and `-o`/`--output`; with no output path the bundle is written
to `frensense-corpus.frc`. With no arguments at all it prints the bundle help.

```bash
frensense bundle mycorpus my.frc            # compile
frensense bundle -c mycorpus -o my.frc       # the same, with named slots
frensense bundle verify mycorpus my.frc      # replay it through the consumer path
frensense bundle info my.frc                 # read what was published (--json for scripts)
```

`frensense bundle verify <corpus> <file.frc>` reloads the built bundle the way a
consumer does, rebuilds its tables, and re-scans every family positive,
negative, held-out pair and generated variant. Expectations live in
`<corpus>/expected.json` (`{"cases": {"<family>:positive": "alerts",
"<family>:negative": "quiet"}}`); an expected outcome that no longer holds
fails the run. `--strict` makes warnings fail too.
[How teaching works](/guide/teachability) explains each stage, and the
[authoring guide](/corpus/authoring) is the full contract.

## Model commands

`frensense capabilities [--json] [--cwe <id>]` reports what the shipped fact
table can model without scanning anything: the built-in pack's sinks, sources,
sanitizers and propagators per language, the class catalogue with its CWE ids,
and whether a CWE can be expressed at all. `--cwe <id>` narrows the report to
that one CWE, and prints the reason when it is not expressible. This is the
deciding input for corpus curation: a family whose sink call is not here cannot
teach the engine anything.

`frensense probe <family-dir> [--json]` scans one corpus family's training pair
under the shipped fact table and reports which sink models matched, whether a path
was found, and what blocked it. It ends in one disposition:
`class-not-expressible`, `no-sink-recognised`, `no-source-recognised`,
`flow-not-proven`, `sanitized-before-sink`, `fact-does-not-separate` or
`separated`. `-b <file.frc>` also loads a bundle. It exits 0 when the engine
separates the pair, 1 when it does not, and 2 on a usage error.

## Corpus commands

`frensense lint <corpus>` takes `--strict`, `--json`, `--coverage`,
`--no-gate`, `--classes <file>`, `--advisories <file>`, `--require-heldout`
and `--dup-threshold <0..1>`. It exits 1 when it finds an error. The
[authoring guide](/corpus/authoring) explains what each check means.
