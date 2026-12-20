---
url: https://frensense.friehub.cloud/whats-new.md
description: A plain-language summary of what each Frensense version added.
---

# What's New in Frensense

A quick look at what changed in each release, written for everyone (no compiler knowledge required).

## 0.10.0 - Money, Logins, and the Mistakes AI Writes

**Frensense now catches six ways money arithmetic goes wrong, and a TypeScript route that changes data without checking who is asking.**

Finance code is where a one-cent error becomes a reconciliation bug and a missing login check becomes someone else's account. Both are patterns AI-written code hits often, and both are now reported from the code itself, not from a rule you have to write.

* **Six money checks, in plain terms.** Money stored in a binary float; two amounts compared for exact equality; dollars added to euros; a total split with integer division; a division rounded so the parts no longer add up; and a fractional amount truncated to a whole number. Each finding names the rule, the language's own CWE, and the fix (integer cents, a decimal type, an explicit exchange rate, or a remainder-distribution policy).
* **One checker for five languages.** TypeScript, Python, Go, Rust and C go through the same detections, so a cent bug is reported the same way in a Node service and a Go ledger. Values are followed through copies, arithmetic and calls, and names that already say "cents" or "minor units" are left alone.
* **A route with no login check is reported.** A TypeScript handler that writes data, reads a record, reaches a dangerous sink or touches request fields now reports `check.route-auth-missing` (CWE-306 / CWE-862) unless something proves authentication first. That can be Express middleware, `router.use`, a NestJS `@UseGuards(AuthGuard)` decorator, Next.js auth middleware, or a branch that rejects the request and exits. Login, signup, password-reset and health routes stay quiet because they are supposed to be public.
* **Predictable randomness in auth code is reported.** `Math.random()` in JavaScript/TypeScript and Python's `random` module are flagged as `weak_random` when the surrounding function or parameter names a credential, so a reset token built from a PRNG is reported while a UI animation is not.
* **A bundle can now prove an IDOR guard.** When you teach Frensense about an object-level authorization bug, the bundle gate checks that the "fixed" twin really adds an ownership guard, that the guard is checked against the logged-in user, and that the family is not riding on a finding the engine already knew. A guard that only looks convincing is rejected.
* **A learned rule stays in its language.** Weak-hash and other weak-crypto facts learned from a Python corpus no longer fire on a TypeScript call that happens to share a name. A rule now remembers the language it was taught in; older bundles keep their previous behavior. A bundle built by this release uses format 14, and an older binary refuses it cleanly instead of misreading it.
* **The report no longer prints a magic slot number.** `--explain-json` writes `arg_slot: null` for a method's receiver and the argument position otherwise, and `--explain` says `(receiver)` in words.

This release ships `frensense-engine` 0.18.2, `frensense-lang` 0.10.2 and `frensense-bundler` 0.12.1 alongside the binary. The engine and language changelogs list the implementation and rule-card detail.

## 0.9.5 - A Scan That Says What It Could Not Decide

**A finished scan now names the places it could not judge, and three reported misses are fixed.**

A scan used to end with a count of the places it reached no verdict on, and with nothing about the calls it had no knowledge of. Both are now listed, one line each, with the file and the line. Three flows that were reported missing now appear: a name bound from a tuple, a value built inside a list comprehension, and the label a finding uses for a method's receiver.

* **A scan says what it could not decide.** `Undecided Sinks` names the sink sites whose walk reached no verdict, so a result no longer hides them behind a number in a caveat. `Knowledge Gaps` names the calls the engine has no fact for, and links to the bundle page, since a rule bundle is what teaches a missing fact. Both lists print at most 8 entries, and `--explain` prints all of them.
* **A tuple assignment binds each name to its own element.** `a, b = q, "x"` gave both names the last element, so a query built from `a` was not reported. A returned tuple now carries the taint of every element to the caller that unpacks it.
* **A comprehension evaluates its element.** `["SELECT " + q for _ in range(2)]` lowered no element expression at all, so the value taken from the list was clean. The Python form is fixed; the JavaScript `.map` form is still open.
* **A finding no longer prints a huge slot number.** A method's receiver is stored as a special value internally, and the report printed it in full. It now reads `(receiver)`, or `(arg 3)` for an ordinary argument. The JSON `arg_slot` field is `null` for a receiver and the argument position otherwise.

On the CVE corpus the release reports 157 findings over 152 cases (was 160): two authorization-object findings on list comprehensions were false positives, and one path-traversal finding reached a method receiver.

## 0.9.4 - Sinks That Know Where They Came From

**A package-scoped sink now reports the class it was taught, more frameworks are recognized, and bundles install about twice as fast.**

Frensense learns sinks per package: `mongoose.findOneAndUpdate` is a NoSQL sink because Mongoose says so, not because the method name looks dangerous. Those scoped rows could lose their class on the way in, so the finding appeared without knowing what it was - and a sanitizer taught for one class could not be matched against it. That is fixed, and the same pass made bundle installation roughly 47% faster on the 1,230-case OWASP Python run.

* **Package-scoped sinks keep their class.** A scoped sink row installs with its own role instead of falling back to "other", so a NoSQL write under Mongoose reports as NoSQL and a class-scoped sanitizer can clear exactly that.
* **Svelte, Angular and Next.js are better understood.** Svelte's `{@html}` helper and SvelteKit `setHeaders` are sinks, with the load/page accessors as sources; Angular components pick up `ActivatedRoute` snapshot and `ParamMap` values; Next.js adds the App Router `draftMode` and `useSelectedLayoutSegments` sources and the Pages Router `router.query`.
* **Faster with a big bundle.** Learned facts are indexed instead of rescanned per insert, and bundle sanitizer/policy joins are built once per evaluation: the OWASP run with 5,000 learned facts fell from 389s to 207.5s with identical results.
* **Policy and hygiene output are separate modes.** `--policy` reports only repository/corpus policy findings, with recorded provenance and a heuristic confidence score; `--hygiene` reports only health findings, including low-severity ones that the default warning floor used to hide.
* **Bundle format 12.** An older bundle still loads unchanged; a bundle built by this release needs this release or newer.

## 0.9.3 - Scans You Can Audit

**A scan now says what it read, what it skipped, and which values a component is handed, so a result can be checked instead of taken on faith.**

A static analysis can only be judged by what it looked at. This release makes that visible: the machine-readable report describes itself, files the default rules skip are reported instead of vanishing, and Angular templates see the values their parents and call sites actually supply.

* **The report explains the scan.** The `analysis` block now records the path that was scanned, that the collection happened locally, and how much of a path was kept, under its own schema version that changes when a key is added. A separate profile file, the JSON report and the MCP analysis block are now built by one component, so they agree field for field. `FRENSENSE_TELEMETRY_PATHS=absolute|relative|basename` chooses how much of a path is recorded; the default is unchanged.
* **A text scan says what it records.** One line on stderr names the report payload and the redaction switch, silent under `--json`/`--sarif`/`--github` and when stderr is redirected. `docs/TELEMETRY.md` explains what is never sent anywhere and how to redact a profile before sharing it.
* **Skipped files are part of the result.** Directories such as `build`, `vendor`, `out` and `cache`, large files and minified bundles were silently dropped, so a project could read as fully scanned with most of its code never read. Those files are now counted in `coverage.files_excluded`, a scan that skipped source is reported as `partial`, and `--include-dir <name>` or `--no-default-excludes` scans what the defaults skip.
* **Angular templates see supplied values.** An `@Input()` set by `<app-hero [raw]="req.query.q">`, or a constructor property filled by `new HeroComponent(san, req.query.q)`, used to be lowered against its own benign default, so a real flaw stayed silent. Bindings and construction arguments now widen the scope the template is analysed with, and the chain is followed across more than one component level, while a constant binding and an unused component keep their safe default.
* **Findings that cannot be located are counted.** A finding whose file was unknown was dropped without a trace in two places; it is now reported in `analysis.suppressed`, so a total never quietly disagrees with the list behind it.

Reports change shape at `analysis.schema_version` 3: `timings` is now `phases`, `truncations` is `caps`, `coverage.files_scanned` is `coverage.files_analyzed`, and the sampled arrays say `*_sample` in their names.

## 0.9.2 - Frensense Stops Calling Your Code Clean

**A scan now reports what it found and what it covered, and never calls your code clean.**

A static analysis can show which dangerous calls it inspected and what reached them. It cannot show that code is safe: it only knows the patterns it has been taught. Frensense used to reduce both answers to one word, "clean", and that word was read as a guarantee it could not make. It is gone, and the report now says plainly what it did.

* **No more "clean" anywhere.** The one-line result reads `No findings reported`, and the JSON report and the AI-agent tools no longer carry a `clean` true/false field. What a scan can show lives in the findings and in the coverage numbers beside them — how many files were read, how many dangerous calls were recognized, and how many the analysis could not decide.
* **A file that was never read now shows up in the result itself.** If the scan skipped files — a language it cannot read, or a file it could not parse — the status says the analysis is partial instead of reporting a finished scan.
* **Silent sink arguments got a more accurate name.** In the JSON report the count previously labelled `clean` under `analysis.verdicts` is now `no_source`: it counts the calls whose arguments had nothing feeding them, which describes the analysis, not your code.
* **Better logs when you want them.** `FRENSENSE_LOG` now actually selects how much analysis logging you get (`FRENSENSE_LOG=debug`, or `--trace` for the short form) and writes it to stderr, so it never mixes into JSON output. Previously the variable switched logging on but its value was ignored, and the lines landed on stdout.

Nothing to migrate beyond the JSON keys: the top-level `clean` and `analysis.clean` fields are removed, and `analysis.verdicts.clean` is now `analysis.verdicts.no_source`. The report schema version is now 2. Read `analysis.coverage` for the denominator behind a no-findings result.

## 0.9.1 - Learned Sanitizers Know What They Sanitize

**A sanitizer learned from a bundle now clears only the kind of risk it was proven for, so "sanitized" can no longer hide a different bug.**

A sanitizer is code that makes a value safe — a SQL escaper, a URL validator, an allow-list checker. When a corpus bundle teaches Frensense a new sanitizer, that fact now records the vulnerability classes it was proven to defeat, instead of counting as safe against every kind of sink. A helper proven to stop SQL injection can therefore no longer silence a command-injection warning about the same value.

The built-in vocabulary is unchanged. The sanitizers Frensense already ships carry no class information, so they keep clearing every class exactly as before; nothing about them gets stricter in this release.

* **One learned sanitizer, one kind of risk.** A fact a bundle learned as "this makes SQL safe" clears SQL findings only: a bundled helper proven for SQL no longer silences a command-injection finding on the same value, and a bundled guard proven for URL checks no longer covers an unrelated sink reached on the same branch. The bundle's own families have to prove the scope, and a fact that silences another class's corpus family fails the bundle build.
* **Bundles say how much they should be trusted.** A bundle is now `certified`, `community` or `custom`. A custom bundle may add sinks, sources and policies but never sanitizers. A community bundle may ship a sanitizer only when it names both the class it defeats and the package it belongs to. Anything weaker is filtered out at load, so a thinly-evidenced community bundle cannot silence your findings.
* **Policies can be retired without breaking anyone.** A bundle can mark a rule `deprecated` — it still fires, but is announced as deprecated and kept out of the default report — or `removed`, which drops it entirely. No more silently deleting a rule id that a pinned bundle still refers to.
* **New ways to see and steer what is hidden.** `--show-suppressed` names the bundle sanitizer that silenced an argument and the classes it was proven for; `--disable-rule` and `--only` (also `[rules]` in `.frensense.toml`) choose which rules a run reports; `--config` points the run at a specific config file.
* **Nothing to migrate.** Existing bundles keep loading, and their sanitizers keep the old, unscoped reading until the bundle is rebuilt; a rebuilt v8 bundle is the one that carries the class scope.

## 0.9.0 - Explainable Scans and Sharper Sinks

**A scan now shows its work at every stage, and more dangerous operations are recognized.**

Frensense has always been able to say "clean" or "vulnerable"; 0.9.0 makes it easier to see *why* it reached that answer, and closes a set of gaps where a real sink was never matched.

* **The summary accounts for every stage.** The scan summary now has one line per phase — parse and lower, graph, checks, taint, report — showing what each phase consumed and produced. A stage that read nothing or took too long is visible without a flag. The graph line counts the value-flow nodes and edges the taint phase walked, and the taint line follows the calls (`1,889 call(s) -> 17 sink call(s) -> 23 argument(s) walked`). The same numbers are in the JSON report under `analysis.graph` and `analysis.funnel`.
* **`--explain` names the calls it flowed through.** When a backward walk crosses a library call the engine has no model for, it now prints `flowed through: callee` instead of hiding that assumption in the stop sites. The explanation also prints the pipeline behind the taint line — call sites skipped and why, calls that matched no sink, sinks armed, and findings each reporting-gate reason dropped — plus the busiest callees that matched no sink, so a large `not_a_sink` points at vocabulary you can teach rather than only a number. `--explain-json` gains an `arg` field, and a method receiver now reads as `receiver` instead of a slot number.
* **More sinks and sources are recognized.** Property assignments (`el.innerHTML = user`, `el.outerHTML`) and JSX attributes such as `dangerouslySetInnerHTML` now report, and the finding points at the write itself. Destructured, rest and nested parameters, destructuring assignments, and Go parameters are bound so their values reach the sink. Quoted subscripts (`cmds['a']`) resolve to the same field as `cmds.a`, library objects that accumulate state (`ConfigParser`, `StringIO`) keep what was stored into them, inline delimiter escapes (`value.replace("'", "&apos;")`) act as sanitizers for the sinks they protect, and multi-hop barrel re-exports resolve deeper. Measured on the OWASP Python suite, the score moved from **0.339 to 0.392** (false positives 32 → 20).
* **"Clean" means the scan decided.** When findings are suppressed or fall below the confidence threshold, the report now says `Status: No findings (N dropped below confidence threshold)` and sets `clean: false`, instead of reporting a clean scan. Unsupported files in a mixed-language tree no longer mark an otherwise complete scan as partial.
* **Severity is one vocabulary everywhere.** The CLI `--severity` flag and the MCP `severity_threshold` now accept the same six labels — `critical`, `high`, `medium`, `warning`, `low`, `info` — and reject anything else before scanning. A severity authored in a corpus family or bundle now reaches the report instead of being overridden by the rule registry's default.
* **The default pack knows more frameworks.** The shipped vocabulary now includes package-scoped facts for Next.js (`next/server`, `next/navigation`, `next/headers`, `next/cache`), Vue 3 and Pinia, NestJS (TypeORM and Mongoose), and Nuxt 3 / Nitro / ofetch.
* **Truncation is no longer silent.** Safety caps that stop a use-after-free walk, a callee scan, or an SSA budget now record themselves in `truncations`, so an incomplete analysis cannot look clean. `FRENSdbg_CAPS` prints each cap firing during a debug run.

## 0.8.2 - Honest Coverage

**"Clean" never means "not analyzed": Frensense no longer reports clean when it couldn't scan a codebase.**

Every scanner has two silent failures: it can find nothing because the code is safe, or because it never looked. Frensense used to print the same words ("Status: Clean", "Analysis Complete: No findings.") for both. On the OWASP Benchmark for Python, that meant calling a 1,230-file tree complete while 622 files contained nothing the engine models and 19 dangerous calls were left undecided.

Starting with 0.8.2, a scan has to show its work:

* **The summary shows the real ratio.** `Files Scanned: 20/400` counts every source file the scan found, including files in languages Frensense cannot read (Ruby, PHP, Java and the rest). A second line names how many were skipped and why, and `Sink Sites` / `Not Recognized` / `Undecided` say how many dangerous operations were actually inspected and how many the analysis could not resolve. `Status: Clean` is reserved for a scan that read everything it found and decided every site; otherwise the status says which part is missing.
* **`--explain` lists the files you did not get.** Alongside the existing "why the engine stayed quiet" records, it prints every unsupported language, the files that failed to parse, the files where nothing was recognized, and the exact sink sites that ended undecided.
* **AI agents get the same answer.** The MCP tools (`frensense_scan_file`, `frensense_audit`, `frensense_diff`) now return an `analysis` block with the coverage numbers, and `clean: true` means "reported nothing, read every file, and decided every site it recognized", not just "reported nothing". An agent that edits code and gates on `clean` is told when a file was never analyzed.
* **CI sees it too.** SARIF reports add coverage fields and a warning notification when files were not analyzed, so a pipeline cannot read a green result for a tree that was only partly scanned.
* **JSON reports gain a few fields** (`analysis.clean`, and `files_found` / `files_not_analyzed` / `files_unsupported` under `analysis.coverage`). Nothing existing was renamed or removed.

This is a reporting change only: the analysis engine is untouched, and every count comes from verdicts the scan already produced.

## 0.8.1 - Scan Progress

**You can now watch Frensense work.**

Before this release, running a scan showed the header and then went quiet until it finished. That silence made it hard to tell whether the scan was progressing or stuck.

Starting with 0.8.1:

* **In your terminal**, a live progress bar updates as each file is processed. It shows the current phase (lowering files, then analyzing the program), how many files have been scanned out of the total, any errors encountered, and how much memory is in use.
* **In CI or when piping output**, clean log lines appear at regular milestones so your pipeline logs stay readable without any special terminal codes.
* **In machine-output modes** (`--json`, `--sarif`), nothing changes: structured output goes to stdout untouched; progress goes to stderr.
* Use `--no-progress` to suppress all progress output if you prefer silence.

The scan summary at the end also now shows **Peak Memory (RSS)** and a **Files Scanned** count.

## 0.8.0 - Package-Aware Scanning and AI Agents

**Fewer false positives. Built-in AI agent support.**

Frensense 0.8.0 was a major release focused on accuracy and integration:

* **Package-scoped facts**: rules now understand which library a call belongs to, so a `.query()` on a harmless UI library no longer triggers the same finding as one on a database driver.
* **MCP server**: Frensense ships a built-in Model Context Protocol server so AI coding agents can run security scans directly without shell commands.
* **Diff-only mode**: scan only the files changed in a pull request, not the whole codebase.
* **Baseline suppression**: accept known findings and only alert on new ones.
* **Hidden source directory scanning**: `.vitepress` and similar dot-prefixed source trees are now scanned alongside regular source files.

## 0.7.0 - Compiler-Mode Engine

**Exact taint paths across functions and files.**

Frensense 0.7.0 rewrote the engine to treat code like a compiler does:

* Every file is lowered to a program graph (IR + SSA form) before analysis.
* Findings include the full source-to-sink path, not just a flagged line.
* Language knowledge (sinks, sanitizers, guards) is separated from the engine and stored in teachable `.frc` bundles.
* Initial language support: TypeScript, JavaScript, Python, Go, Rust, and C.
