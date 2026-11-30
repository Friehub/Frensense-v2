# frensense-bundler

Compiles paired vulnerability corpus families into `.frc` knowledge bundles consumed by the Frensense engine, CLI, and MCP server.

> Part of [Frensense](https://github.com/Friehub/Frensense-v2) - a
> deterministic SAST scanner. Docs: <https://frensense.friehub.cloud>.

---

## Overview

Frensense is corpus-driven rather than rule-scripted. Security knowledge is expressed as paired source-file fixtures - a vulnerable variant and its safe counterpart - which the bundler compiles into a binary `.frc` bundle. The engine loads these bundles at scan time to detect the modelled vulnerability class across real codebases.

```sh
frensense bundle <corpus-dir> <output.frc>
```

---

## Corpus Directory & File Structure

Families are organized hierarchically by language and CWE taxonomy:

```text
my-corpus/
├── c/
│   └── cwe_416_uaf/
│       ├── c_cve_2026_56109_alsa_positive.c
│       ├── c_cve_2026_56109_alsa_negative.c
│       ├── c_cve_2026_56109_alsa_heldout_positive.c
│       └── c_cve_2026_56109_alsa_heldout_negative.c
├── python/
│   └── cwe_022_traversal/
│       ├── py_file_traversal_positive.py
│       └── py_file_traversal_negative.py
├── typescript/
│   └── cwe_089_sqli/
│       ├── ts_pg_sqli_positive.ts
│       └── ts_pg_sqli_negative.ts
└── dist/
    └── my-corpus.frc
```

### File Naming

| Convention | Meaning |
|:---|:---|
| `*_positive.<ext>` | Primary vulnerable variant |
| `*_negative.<ext>` | Primary safe/remediated variant |
| `*_positive2.<ext>`, `*_negative2.<ext>` | Additional training variants (multi-path evidence) |
| `*_heldout_positive.<ext>` | Blind validation variant - excluded from bundle compilation |
| `*_heldout_negative.<ext>` | Blind validation variant - excluded from bundle compilation |

**Language prefixes are recommended, not required.** A family's language comes from its file extension. Two files that share a stem but not a language (a `foo_positive.py` next to a `foo_negative.ts`) are split into per-language sub-families - `foo (python)`, `foo (typescript)` - and a warning names the colliding files, because learned facts are language-blind and one stem must never vote across two languages. A prefix (`c_`, `py_`, `ts_`, `rs_`, `go_`) keeps ids readable but changes nothing about grouping.

**Held-out files** (`_heldout_`) are skipped during fact extraction. They are used by the replay runner to verify that the compiled bundle generalizes beyond the training fixtures rather than memorizing file-specific AST structure.

---

## Metadata Block (`[frensense]`)

Every positive variant must begin with a structured `[frensense]` metadata comment block within the first 30 lines. This is parsed by the bundler and embedded in the `.frc` bundle as a `BundlePattern` surfaced to end users in CLI, LSP, and MCP outputs.

```typescript
// [frensense]
// observation: User-controlled target URL passed directly to fetch without host verification
// impact: SSRF allows internal network scanning and cloud metadata exfiltration
// improvement: Validate target hostname against an allowlist before dispatching fetch
// cwe: CWE-918
// cvss: 8.6
// owasp: A10:2021
// severity: High
```

### Fields

| Key | Type | Required | Description |
|:---|:---|:---:|:---|
| `observation` | String | Yes | Precise technical summary of the unmitigated condition |
| `impact` | String | Yes | Realistic security consequence if exploited in production |
| `improvement` | String | Yes | Actionable, prescriptive remediation guidance |
| `cwe` | String | Yes | Standard identifier (e.g. `CWE-89`, `CWE-918`, `CWE-79`) |
| `cvss` | Float | Yes | Base score between `0.0` and `10.0` |
| `owasp` | String | Recommended | OWASP Top 10 category (e.g. `A01:2021`, `A03:2021`) |
| `severity` | Enum | Yes | `Critical`, `High`, `Warning`, or `Info` |
| `package` | String | Recommended | Framework package provenance - see [Framework Provenance Scoping](#framework-provenance-scoping-package) |
| `sanitizer` | String list | Optional | Sanitizing calls this family declares, comma separated |
| `sanitized-args` | Slot list | Optional | Argument slots those sanitizers validate (`1` or `1,2`); absent = every argument - see [Sanitizer slot scopes](#sanitizer-slot-scopes) |

### Formatting Constraints

- **Comment syntax**: Python uses `#`; C, TypeScript, Rust, and Go use `//`.
- **Block termination**: The block ends at the first blank line or code line.
- **Negative files**: Must NOT contain a `[frensense]` block. Begin with a single descriptive comment:
  ```typescript
  // SAFE: target hostname is validated against an allowed host list before calling fetch
  ```

---

## Framework Provenance Scoping (`package:`)

For framework-specific or third-party library rules, declare the framework package in the metadata block:

```typescript
// [frensense]
// observation: User-controlled file parameter passed to res.sendFile without directory boundary check
// package: express
```

- **Bundle format**: qualified facts carry `package: Option<String>` since format v6; the current format is v10. A bundle is version-checked on load, so a fact written by a newer writer is refused rather than misread.
- **Engine scoping**: The engine binds sinks, sanitizers, and policies to files that explicitly import or declare the specified package. Calls to matching method names in other frameworks (e.g. Next.js, Electron, Hono) remain unaffected.
- **Blast-radius quarantine**: A candidate fact carrying a `package` field may only be published into the bundle if the voting family actually imports or declares that package.

Common values: `express`, `next`, `hono`, `fastify`, `sequelize`, `typeorm`, `jspdf`, `multer`.

---

## Sanitizer slot scopes (`sanitized-args:`)

A learned sanitizer silences taint, so the bundle has to say *what it validates*.
By default a guard-style fact validates every argument the call receives and the
receiver it predicates on. Declare the slots to narrow it:

```python
# [frensense]
# sanitizer: check_policy
# sanitized-args: 1
```

`check_policy(allowlist, value)` then validates only `value`; taint arriving in
argument 0 (or the receiver) still reaches its sink, so a fact cannot silence a
finding it was never proven for. The build-time cross-class canary replays the
fact with the same slot set, so a narrowed fact that stops separating a
family's negative fails the build instead of shipping.

Authoring is optional. A fact whose families declare no `sanitized-args:` line
is **probed** by the build - guard-style facts through the guard map, transform
facts through the argument edges their cut covers: the published fact, narrowed
to one slot, is replayed against the families that taught it, one slot per
argument position those samples are seen to pass (the call's observed arity, so
a guard on a later argument of a wide call is still found), and a slot that
still silences their negatives - while those negatives alert with no fact at
all - is a slot the corpus itself proves. So `frensense-bundler -c corpus -o
out.frc` ships slot sets with no authoring at all, and `sanitized-args:` is
how you state one the probe cannot infer (a transform sanitizer, or a guard
whose evidence is thinner than one family). A fact no probe pins keeps the
all-arguments reading rather than being narrowed on a guess.

Slots ride in the bundle payload's side tables (`sanitizer_scopes` for classes,
`sanitizer_args` for slots) rather than in a fact variant, because the engine's
`SanitizerFact` shape is published API. Bundles written before format v9 carry
no slot table and keep the all-arguments reading.

---

## Quality Contract

The replay gate decides every candidate fact by two rules, not by a promised
100%/0% rate:

- **Existential vote.** At least one family that proposed the fact must
  separate under it: its positive alerts *and* its negative stays silent. A
  voter that cannot separate anything of its own cannot veto the fact either.
- **No regression.** Under the fact, no already-clean negative may start
  alerting, and no family that separated at baseline may stop separating.

A fact no voter separates is rejected and the family teaches nothing; the learn
report (`FXREPORT=<path>`) says which side failed and why. A candidate whose
call already receives taint from another candidate sink is rejected as a
downstream echo, so the family's knowledge stays on the upstream defect. CI
runs the gate on every push.

---

## License

GPL-3.0-only - see [LICENSE](https://github.com/Friehub/Frensense-v2/blob/main/LICENSE).
