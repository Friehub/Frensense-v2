# Frensense Teachable Static Analysis Architecture

Frensense v2 is built with a strict separation between **analysis mechanics** and **security domain knowledge**:

1. **The Engine Core (`frensense-engine`)**: A deterministic compiler that lowers source code across multiple languages to a common Intermediate Representation (IR), builds Control Flow Graphs (CFG), Static Single Assignment (SSA) def-use chains, and an interprocedural Sparse Value Flow Graph (SVFG).
2. **Knowledge Bundles (`.frc`)**: Self-contained, blake3-checksummed binary packages carrying learned facts that teach the engine about frameworks, APIs, sinks, sources, and policies.

This design makes Frensense 100% teachable without modifying engine source code or learning proprietary query languages (such as CodeQL QL or Semgrep DSL).

---

## 1. The Twin-Example Learning Model

Knowledge extraction operates on **corpus families**: pairs of positive (vulnerable) and negative (remediated) code examples.

```
family/
  ├── family_positive.<ext>   # Vulnerable pattern
  └── family_negative.<ext>   # Remediated pattern
```

### Extraction Workflow
1. **Lowering**: Both files are parsed via Tree-Sitter and lowered to Frensense IR.
2. **Differential Analysis**: The bundler (`frensense-bundler`) compares the two IR graphs to isolate the exact point of divergence:
   - Was a dangerous sink call removed or replaced?
   - Was a sanitizer or escaping function inserted?
   - Was an authorization or range check guard added?
3. **Candidate Proposal**: The bundler formulates a candidate `LearnedFactEntry`.
4. **Replay Verification Gate**:
   - The engine is instantiated with the candidate fact.
   - The positive file is scanned; it must alert with expected severity and classification.
   - The negative file is scanned; it must produce zero findings.
   - Regression prevention: All other families in the corpus must maintain their existing verdicts.
   - Facts that fail this test are discarded. Facts that pass are serialized into the `.frc` bundle.

---

## 2. The 13 Teachable Subsystems

The table below details the 13 subsystems supported by `LearnedFactEntry` (located in `frensense-engine/src/analysis/taint/facts.rs`):

| # | Fact Variant | Scope & Responsibility | Engine Impact |
|---|---|---|---|
| **1** | `Sink { call, dangerous_args, binding_args_safe }` | Named function or method call that executes dangerous operations when tainted. Supports slot-specific danger and parameterized safe binding channels. | Taint analyzer checks if any path from an untrusted source reaches the designated argument slot. |
| **2** | `Source { pattern }` | Named call or property access that introduces untrusted external data into the function scope. | Injected into `TaintConfig::sources` during IR scanning. |
| **3** | `Sanitizer { call, kind, guard_style }` | Function that strips taint from its inputs or guards an execution branch. | Cuts taint flow on paths passing through the sanitizer. |
| **4** | `Propagator { call, input_args, preserves_taint }` | Helper call or transformation that transfers taint from arguments to return value. | Propagates taint across unmodeled utility wrappers and converters. |
| **5** | `Policy { rule, when_call, require, scope, ... }` | Co-occurrence requirement: when `when_call` is present, specified guards, bound checks, or argument requirements must also be satisfied. | Evaluated by `checks::policy` across function or module scope. |
| **6** | `Check { rule, call, message, unless_guard, ... }` | Structural, non-dataflow pattern check firing on presence of a call unless qualified by a guard or bound check. | Legacy check fact, losslessly normalized into `PolicyFact`. |
| **7** | `MemoryContract { name, returns_fresh, return_capacity, consumes_params }` | Interprocedural heap allocation and deallocation signatures for systems languages (C, Rust). | Powers Use-After-Free (UAF) and Double-Free checkers. |
| **8** | `WeakCrypto(WeakCryptoFact)` | Detection of obsolete or broken hashing, cipher, or PRNG primitives. | Evaluated by `checks::weak_hash` and cryptographic rule checkers. |
| **9** | `GuardBypass(GuardBypassFact)` | Allowlist containment callees and credential sink identifiers. | Detects flawed URL/hostname allowlist bypasses and credential leakage. |
| **10** | `SchemaPolicy(SchemaPolicyFact)` | Identifiers for schema validation builders, enforcers, and bound keywords. | Suppresses alerts when inputs pass through certified schema validators. |
| **11** | `GrammarRole { language, node_kind, role }` | Dynamic Tree-Sitter AST node role mapping (Functions, Calls, Declarations, Branches). | Allows the engine to parse and classify new language constructs dynamically. |
| **12** | `GrammarFeature { language, node_kind, feature }` | Dynamic syntax feature classification (Destructuring, Template Strings, Ternaries). | Extends IR lowering logic to support language-specific expressions. |
| **13** | `IdorFinderSink { call, keys }` | Data-access query methods and multi-tenant access control payload keys. | Arms the taint IDOR class and the relational (§3.1) trigger: a finder call whose key is request-derived. |

### 3.1 Relational authorization (`authz_objects`)

The function-scoped check `checks::authz` asks the question value flow cannot:
*may this principal act on this object?* For every call whose last segment is
an `IdorFinderSink` entry and whose key is request-derived, it looks for one of
two proofs in the IR and reports the load when neither holds.

| Proof | Shape | Rule otherwise |
|---|---|---|
| **scoped** | `findOne({ _id: id, userId: req.user.id })`, `filter(id=id, owner=user)` — owner field bound to a principal in the query itself | `authz_object_access_unproven` (CWE-639/862) |
| **guard** | a dominating branch comparing the record's owner field with a principal whose reject path cannot reach any use of the record | `authz_object_access_unproven` |
| **contradicted** | a guard that compares the owner field with *request* data (`doc.userId !== req.params.userId`) — both sides caller-controlled | `authz_object_access_contradicted` (CWE-863) |

A **principal** is any expression whose dotted path contains an
`auth_guard_hints` entry (`req.user`, `request.user`, `g.user`, `session.user`,
`currentuser`, `loggedinuser`, ...). An **owner field** is an `idor_keys` entry
or a name carrying the `_id`/`Id`/`ID` suffix. Records are the call result, or
the pointee of an out-parameter argument (`db.First(&u, id)` in Go,
`&record` in C) when the callee returns only a handle.

### 3.2 Route-declared path parameters

A handler's path parameter is attacker-controlled even when the author never
names a request object. Lowering records the names a route declares on the
handler IR (`FunctionIR::route_params`), and `is_source` treats a parameter
with one of those names as a source: the router fills it from the URL.

| Framework | Route shape | Declared parameter |
|---|---|---|
| Express / Fastify / Hono | `app.get("/users/:id", (req, res) => ...)` | `id` |
| NestJS | `@Get(":id") findOne(@Param("id") id)` | `id` |
| Next.js (App Router) | `app/api/users/[id]/route.ts`, `[...path]`, `[[id]]` | `id` / `path` |
| Next.js (Pages API) | `pages/api/users/[id].ts` | `id` |
| Flask | `@app.route("/users/<int:user_id>")` | `user_id` |
| FastAPI / Starlette | `@app.get("/items/{item_id}")` | `item_id` |
| gin / echo / chi / fiber | `r.GET("/users/:id", getUser)` | `id` |
| net/http / gorilla | `http.HandleFunc("/users/:id", getUser)` | `id` |
| named handler | `app.get("/users/:id", listUsers)` | `id` on `listUsers` |

Decorator registrations match with or without their `@` sigil, so NestJS's
`@Get(":id")` and Flask's `@app.route(...)` reach the same predicate. Next.js
declares its segments in the directory name, so a route file's exported verbs
(`GET`, `POST`, ...) inherit them. Converters are stripped in either position
(`<int:user_id>`, `{id:int}`, `<path:name>`), regex parameters keep their name
(`<re("[0-9]+"):id>`), and a parameter the route does not declare stays clean -
the negative twin asserts exactly that.

Coverage follows the pack, not the code: a language whose vocabulary declares
finder sinks is checked.

| Language | Finder vocabulary | Status |
|---|---|---|
| JavaScript / TypeScript | `findOne`, `findByIdAndUpdate`, `find`, `updateMany`, ... | checked |
| Python | `filter`, `filter_by`, `get_object_or_404`, `find_one`, ... | checked |
| Rust | `find_by_id` (SeaORM), `find_one` (Mongo), `find` (Diesel) | checked |
| Go | `First`, `Take`, `Last`, `Find`, `Delete` (GORM) | checked |
| C | none — no C ORM defines portable finder names | silent by design; a bundle can supply them per codebase |

### 3.3 Cross-runtime route join (`http_boundary`)

The only analysis that reads two runtimes at once. Every other one stays
inside a single program; the HTTP contract is the boundary they share, and
nothing else relates the URL a client builds to the route a server answers.

It runs in two phases, because one program is never the whole project: the CLI
scans a tree in per-language groups, so a route registered in Python and a
call made in TypeScript are lowered into different programs. Lowering
therefore *collects* `checks::http_boundary::Evidence` into every `ScanResult`
- what that program serves, what it asks for - and the runner merges the
evidence of every group and calls `join` once, over the whole project.

Both halves come from data that already exists:

- **server**: each handler IR's `route_paths` (`"GET /users/:id"`), recorded at
  lowering from the registration call's literal pattern - Express, Fastify,
  NestJS, Flask, FastAPI, gin, echo, chi, fiber, net/http - or from the route
  file's own path for Next.js. Static routes are recorded too; only the
  *parameters* of a pattern are conditional on it having any.
- **client**: calls whose callee is in `FactTable::http_clients` with a path
  expression, plus calls that hand a client an options object with a local
  `url`/`uri` (`client.post({ url: "/api/users" })`) whether or not the callee
  is in the vocabulary. `fetch`, `axios.get`, `ky.get`, `got.post` for JS/TS;
  `requests.get`, `httpx.post`, `urllib.request.urlopen` for Python;
  `http.Get`, `client.Do`, `resty.Get` for Go; `reqwest::get`, `Client::post`
  for Rust. The value is resolved through the IR, so a concatenated or
  interpolated path joins as a pattern: fixed text stays literal, each
  interpolated part is a wildcard segment.

A call matches a route when the segment counts agree, every literal segment
equals the route's, dynamic segments (`:id`, `<int:id>`, `{id}`, `[id]`,
`[...slug]`) accept anything, and the methods agree - `route`-style
registrations accept every method, `@app.get(...)` only GET.

**Mount prefixes.** A router mounted where the registration cannot see it -
`include_router(users.router, prefix="/api/v1")`, `app.use("/api", r)`,
`Blueprint(url_prefix=...)`, `APIRouter(prefix="/items")` - serves
`/api/v1/users/1` from a `/users/{id}` pattern. Two bounded rules recover that:
a request also matches a pattern that is a *tail* of it (for patterns carrying
at least one literal segment), and a pattern with no literal segment of its own
(a router root: `/`, `/{id}`) is offered once per mount prefix the project
declares - `Evidence::mounts`, collected from the mount calls and `prefix`
keywords the project writes - after which the tail rule applies. Neither rule
guesses: the request has to carry the literal the project itself declares.

`http_boundary_unmatched_route` (Hygiene tier, warning severity) reports a
client request no handler serves. It is deliberately conservative: only
same-origin absolute paths are joined (an absolute URL names another service),
and a project that registers no route at all is silent - a frontend-only scan
has nothing to join against. The public write-up lives in
docs-site/architecture/checkers.md.

---

## 3. Working with `.frc` Bundles

### Building a Knowledge Bundle
```bash
# Check the families, then compile every positive/negative pair in a directory
frensense lint path/to/corpus --strict
frensense bundle path/to/corpus output_bundle.frc
```

### Scanning with a Knowledge Bundle
```bash
# Explicit flag
frensense path/to/project --corpus-bundle output_bundle.frc

# Environment variable (used by MCP and LSP servers)
export FRENSENSE_CORPUS_BUNDLE=/path/to/output_bundle.frc
frensense path/to/project

# Auto-discovery
# Drop 'frensense-corpus.frc' in the project root; the CLI auto-discovers it.
```

### Safe Fact Precedence
When merging bundle facts over built-in language tables:
- Learned facts take precedence over built-in defaults.
- Narrow knowledge cannot be widened: an "all arguments dangerous" rule from a generic spec cannot overwrite a specific, slot-restricted signature learned by a bundle.
- Multiple bundles accumulate additively with deduplication on `(rule, call)` pairs.
