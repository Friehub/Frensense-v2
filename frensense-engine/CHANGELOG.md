# Changelog
All notable changes to this crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This crate versions and ships independently of the `frensense` binary: the
binary pins a compatible range (`0.8.x` today), not this release's version.
Built-in vocabulary tables live in `frensense-packgen`; the `.frc` envelope
lives in `frensense-bundler`. Their changes appear here only when they alter
what this crate does.

## [0.18.2]

### Added

- **Monetary precision checks for all supported languages.** The new
  `money_precision` non-dataflow checker reports two LLM-frequent finance
  defects over the lowered IR: `money_float_storage` (CWE-682) fires when a
  monetary value is declared as `float`/`double`/`f32`/`f64` or converted
  through a binary-float parse (`parseFloat`, Python `float()`, Go
  `strconv.ParseFloat`/`float64()`, C `atof`/`strtod`), and
  `money_float_equality` (CWE-697) fires when a monetary value is compared
  for exact equality (`==`/`!=`/`===`/`!==`) with floating-point evidence
  such as a float literal, a float-typed value, or a `/` result in a
  dynamic-typed language. Money names are token-split camelCase/snake_case
  against a narrow noun table, and explicit minor-unit names (`amountCents`,
  `price_minor`) and integer comparisons stay silent. Probes cover
  TypeScript, Python, Go, Rust and C, so the check has no language-specific
  branch.

- **Monetary arithmetic checks for all supported languages.** Four more rules
  on the `money_precision` checker catch LLM-frequent finance mistakes:
  `money_currency_mixing` (CWE-682) flags arithmetic or comparison between
  operands named for different ISO currencies (`usdAmount + eurAmount`),
  `money_integer_division` (CWE-682) flags Python `//` and typed-integer `/`
  on monetary values while excluding unit-scale literals (1/10/100/1000),
  `money_rounding_drift` (CWE-682) flags rounding/flooring a monetary division
  (`round(total / parts, 2)`, `Math.round(total / parts * 100) / 100`) without
  remainder distribution, and `money_truncation` (CWE-681) flags
  floor/trunc/int conversions of fractional monetary values. Money-ness and
  currency propagate through copies, arithmetic and calls over the IR, and
  probes cover TypeScript, Python, Go, Rust and C.

- **Route authentication coverage for TypeScript handlers.** The new
  `route_auth` checker (`route_auth_missing`) reports a TypeScript route
  handler that performs a sensitive action without an effective authentication
  guard. A guard counts when it is an entry guard (Express middleware argument
  or `router.use(...)`, a NestJS decorator such as `@UseGuards(AuthGuard)`, or
  a Next.js/Express auth middleware), or when an auth-conditioned branch that
  rejects and exits dominates the action. Sensitivity is structural - a
  mutating HTTP method, a DB/ORM finder, a sink signature, a privileged route
  name, or request-field access - while credential entry points such as login,
  signup, password reset and health checks stay silent. The check consumes the
  default-pack `auth_guard_hints` / `credential_context_hints` through a
  shared `FactTable` matcher, and the auth-condition/principal proofs moved
  into `analysis/forward/auth_guard.rs` so the authorization checker and IDOR
  suppression use the same mechanism.
- **Route metadata is extracted from registration, middleware, decorators and
  Next.js file paths.** `harness/routes.rs` records the method and pattern of
  Express/NestJS/Python route registrations, attaches middleware guards only
  to later routes on the same receiver, associates decorators with the next
  method/function only, and gives App Router `route.ts` exports their
  method-and-path and pages/api default handlers their `ANY` path. Earlier
  middleware arguments no longer become the route target, so a middleware
  helper is not analyzed as the handler.

### Fixed

- **A guarded IDOR query no longer emits a duplicate `Idor`-class taint
  finding.** The authorization checker already suppresses a finder call that
  binds an owner field (or the keyed identity value) to the authenticated
  principal, but the taint emitter still reported the same call because it
  only knew the dominating auth-guard bound. `analysis::forward::idor_guard`
  now mirrors the checker's scoped proof - a principal-valued keyed argument
  or an owner field (`*_id` / `*Id` / `*ID` or declared IDOR key) whose stored
  value is a principal - and suppresses the taint emission, so a guarded
  negative stays silent both during replay-gate trials and in a consumer scan.
  The auth-guard suppression helpers moved out of `predicates.rs` into the
  new module (`predicates.rs` 1108 -> 956 lines).

## [0.18.1]

### Changed

- **A policy rule name that carries a receiver is matched against the whole
  call path.** `WeakPrimitiveRule` entries were matched on the callee's last
  segment only, so a pack entry for `Math.random` also fired on any unrelated
  `.random()` (`rng.random()`, a `random()` method on a user object). A rule
  name containing `.` now compares against the resolved receiver path
  (`Math.random`, `random.randint`); undotted names keep the last-segment
  match, so `createHash` and `hash` behave exactly as before. Needed for the
  `weak_random` pack table, which must not collapse `crypto.randomUUID` or a
  user object's `.random()` into the PRNG rule.

### Fixed

- **`requires_credential_context` now gates the bare-call shape too.** The
  flag only guarded the selector shape (`createHash('md5')`), so a rule
  listed under `bare_calls` fired everywhere regardless of its declared
  context. No shipped rule changed behavior (the built-in bare `md5`/`sha1`
  entries declare `requires_credential_context: false`), but a pack rule that
  is only a violation in a credential context - a predictable PRNG feeding a
  token - could not be expressed.

## [0.18.0]

### Breaking

- **`WeakCryptoFact` gained `language: Option<String>`.** A bundle-learned
  rule now carries the language its family was written in; `None` keeps the
  legacy/default-pack unscoped behavior. Every constructor must set the
  field, and the `.frc` payload layout for the `weak_crypto` variant moved
  (`frensense-bundler`'s `BUNDLE_VERSION` 14).

### Fixed

- **Learned weak-crypto rules are language-scoped.** The weak-hash checker
  matched only the call's last segment, so a rule learned from a Python
  family (`fast_hash`, `app.run`) fired on a TypeScript call with the same
  name. `WeakCryptoFact::language` is compared against
  `FunctionIR::language`; an unscoped rule (`None`) still applies to every
  language, which is what the default pack and older bundles carry.

## [0.17.0]

### Fixed

- **Python container literals keep their shape, and `Object.assign` copies
  fields.** `{...}`, `[...]`, `(...)` and `{a, b}` were not classified, so the
  lowering collapsed a dict to its last value and `merged["cmd"]` after
  `{**base, "mode": "fast"}` read the wrong variable. They are
  `NodeRole::Composite` now, with `pair` entries keyed, which also gives
  `d["k"]` field-sensitive reads. `Object.assign(dst, src)` repeats every field
  store the function makes on `src` onto `dst`, and a keyed read of a merged
  dict finds them. `probe_31_python_dict_merge_unpack` and
  `probe_18_object_assign_target` pass un-ignored.
- **A method that returns its receiver keeps the object.** `return this` makes
  the call result the same object, so `qb.setCommand(x).build()` resolves
  `build`. The verdict moves from `Clean` to `Unknown`; the probe still fails on
  the store read, so it stays ignored.
- **Four more call shapes now carry their data across the call boundary.**
  - A function value passed to a callee that then calls it:
    `runWith(cb, val)` with `cb(val)` inside. The callee's own arguments now
    feed the callback body from its first formal.
  - Spread arguments: `f(...args)` passed the array as ONE value, so the
    callee's later formals never bound. Each element store now feeds the
    formal at its position, through the copy chain.
  - A container the callee allocates and returns: `wrap(x).data`. The
    callee's stores on the returned object now feed the caller's field reads
    of the call result.
  - Event registration and dispatch: `bus.on("x", handler)` makes `handler`
    the target of `bus.emit("x", v)` on the same receiver, and the event name
    is not passed as an argument.
  `probe_55_callback_parameter_dispatch`, `probe_60_spread_arguments`,
  `probe_57_return_object_field` and `probe_async_01_event_emitter` pass and
  are un-ignored. The passes moved to `analysis/forward/returned.rs`,
  `analysis/forward/closure.rs` and `graph/callgraph/events.rs` so no file grew
  past its size limit.
- **A call resolves through the program shapes it used to drop.** Three gaps,
  all in how a call site finds its target: an inline IIFE callee
  (`((v) => { eval(v); })(req.body.x)`) lowered to `CallPointer { func_ptr:
  Unknown }` because the callee was a function expression, so the body had no
  caller and its sink saw nothing; a call to one of the function's own
  parameters (`cb(val)`) was recorded as an external callee named `cb`; and
  `fn.call(thisArg, ...)` / `fn.apply(thisArg, [..])` named no method, so the
  receiver function was never the target. The call now points at the extracted
  `<fn@N>` body, a call to a parameter is a call through a function value (the
  callback pass binds it), and `.call`/`.apply` resolve to the receiver plus a
  one-slot argument shift. `probe_14_iife_argument` and
  `probe_66_call_apply_dispatch` pass un-ignored.
- **Go's `append` is modelled, so `a = append(a, r.FormValue("c"))` and a later
  `exec.Command("sh", "-c", a[0])` report.** `append` is a builtin, not a
  method, so the receiver-mutating method list never saw it: the new element got
  no heap store and the result carried no element source. Argument 0 is now the
  container for both.
- **Six more language shapes carry their data to the sink.**
  - Python `yield` is a return, so the yielded value reaches the caller's loop
    variable and a sink in the loop body sees it.
  - A Go channel send writes the channel, so a receive on it reads the sent
    value.
  - A C out-parameter: `f(&x)` now links `x` to the callee's writes through
    the pointer, keyed on the `AddressOf` argument.
  - Constant propagation no longer prunes a variable whose address escapes
    (`ValueInfo::address_taken`), which the out-parameter edge needs.
  - A struct field read keeps its guard facts across lowered temporaries of
    the same member path, so an early-return guard still refines it.
  - A numeric method name is an element call (`table[0](x)`) and resolves
    through the slot's store source.
  `probe_24_python_generator_yield`,
  `probe_ml_02_go_channel_concurrency`, `probe_62_c_pointer_outparam`,
  `probe_fin_02_c_function_pointer_strategy_vtable`,
  `probe_fin_03_ring_buffer_zero_alloc_slots` and
  `probe_ps_01_early_return_guard` pass and are un-ignored. The new passes live
  in `graph/callgraph/element_calls.rs`, `graph/svfg/builtins.rs`,
  `analysis/value_addr.rs`, `analysis/value_info.rs` and
  `analysis/taint/engine/guard_paths.rs`, so no file grew past its size limit.
- **Named arguments, class receivers and container transforms keep their
  data.** Three more shapes lost the flow at a call boundary.
  - A Python keyword argument (`run(cmd=q)`) bound to the callee's positional
    slot, so a callee that reads `param.get("name")` from its formals saw no
    source. The new pass keys an argument on its own name and joins it to that
    formal read. `probe_61_python_kwargs_interprocedural` passes.
  - `this` and `super` were not identifiers, so a method body that read
    `this.field` had no receiver. They lower as `NodeRole::Identifier` now,
    every method gets a receiver formal named `this` at slot 0, and a call
    that returns its receiver records a receiver alias, so two calls on one
    object pair their `this.field` store and load. A constructor guess from an
    uppercase name may only bind a bare program name, never a
    class-qualified key, which keeps package-scoped sinks correct.
    `probe_64_method_chaining_fluent` passes.
  - `map`, `filter`, `slice`, `concat`, `Promise.all` and `append` return a
    new container, so an element read of the result matched no store. The
    object-root pass follows those transforms to the source container.
    `probe_async_04_promise_all_aggregate` passes.
  The new passes live in `analysis/forward/named_args.rs`,
  `analysis/forward/receiver_edges.rs` and
  `analysis/forward/heap_model.rs`.

### Breaking

- **A call operand is a type, not a sentinel index (#282).** `ArgSlot` is
  now `Receiver | Arg(u32)`; `SinkFinding::arg_slot`,
  `NodeKind::ActualArg::arg_index`, `PathStep::CallArgument::slot`,
  `FunctionEntry::arg_slots` and `SinkFindingBuilder::arg_slot` use it, and
  `RECEIVER_ARG_INDEX` is gone. `usize::MAX` was not an argument position, it
  overflowed on `arg_slot + 1`, and it serialized as a 64-bit number that has no
  meaning on a 32-bit host. One sentinel now names a receiver in every format:
  `u32::MAX`. The `svfg/v1` artifact already wrote it, and the `Svfg` serde
  form (`serialize` feature) wrote `u64::MAX` until now; its `arg_index` field
  narrowed from `u64` to `u32`, so `Svfg` bytes written by an earlier release
  are unreadable. Matching on `ArgSlot` needs a `_` arm (`#[non_exhaustive]`).
- **Grammar-fact lookups follow the naming and typing conventions (#284).**
  `FactTable::get_grammar_role` is now `grammar_role`, and
  `FactTable::has_grammar_feature` is now `learns_feature`, returning `bool`.
  The old `Option<bool>` documented a denial state that never existed: a `.frc`
  bundle adds a feature the built-in spec does not know, and `false` now means
  "the bundle has no opinion, fall back to the spec". The ten lowering call
  sites and both test files follow the new names.

- **Serialized IR identifiers are fixed-width `u32` (#283).** `VarId`,
  `BlockId`, `NodeKey::instr_idx`, `ExtractValue::index` and every source span
  used to serialize as `usize`: 8 bytes each on a 64-bit host, and a value that
  needs all 64 bits (the receiver sentinel) could not be decoded on a 32-bit
  host at all. They now encode as `u32` through `ir::wire`, and a value that
  does not fit is refused with a named error instead of being truncated. Any
  `FunctionIR` bytes written by an earlier version are unreadable; the
  in-memory representation is still `usize`.
- **`NodeKind` is now `#[non_exhaustive]` (#263).** Downstream crates can no
  longer exhaustively match or directly construct `NodeKind` without a
  wildcard arm; adding new node kinds in future releases is now additive.
- **`SvfgNode` no longer implements `Serialize`/`Deserialize`, and `Svfg::nodes`
  is now `pub(crate)` (#266).** Use `Svfg::nodes()`, `Svfg::node_count()`, and
  the canonical `Svfg` / `SvfgArtifact` codecs instead of inspecting or
  serializing runtime `FxHashMap`/`FxHashSet` fields.

### Added

- **A graph key says what it is (`KeyRole`).** `NodeKey::role` returns
  `Var`, `CallSite`, `TerminatorUse` or `Param { slot }`, so a reader no longer
  compares `VarId(usize::MAX)` or `usize::MAX - 1` to find out which node it
  holds. The reserved indices live once in `graph::svfg::key_role`, the builder
  uses `NodeKey::call_site`, `NodeKey::terminator_use` and `NodeKey::param`
  instead of arithmetic, and the artifact's sentinel band is sized from the
  same constants with a compile-time check. The `svfg/v1` bytes do not move:
  the pinned-bytes test still passes.
- **Content-addressed lowering cache (`GraphStore`, #262).** A scan that
  repeats over the same tree can skip lowering a file whose content, path and
  engine identity did not change. `ProgramBuilder::with_graph_store` attaches
  a store, `ProgramBuilder::graph_store_stats` reports hits and misses, and the
  new `graph-cache` feature (it pulls `serde` and `bincode`) enables the pair.
  `ProgramBuilder::with_cache_context` names the knowledge the lowering ran
  under (for example `frensense_bundler::format::default_pack_blake3_hex()`),
  so a changed pack or bundle starts a fresh set of keys. Without a context, a
  scan that supplies a fact table is not cached: facts decide which calls are
  route registrations, so an unnamed table cannot be trusted to reuse an entry.
  The store writes one file per input, named by a hash of path, extension,
  source text, that context, `IR_FINGERPRINT` and the engine version; `put`
  writes a temporary file and renames it, so a reader never sees a partial
  entry; every
  `put` evicts by age and by size in a deterministic order (oldest first). A
  missing, truncated, foreign or corrupt entry is a clean miss that deletes the
  file and rebuilds it, never a wrong graph. Measured on
  `frensense-engine/src` (233 files, release): a cold run lowered in 2 693 ms
  and wrote 8.1 MiB; a warm run served all 233 files from the store in 992 ms
  (2.7x on the lowering phase), and every function came out byte-identical.
  On a real tree (`friehub-core/sites`, 153 JS/TS files, release, shipped
  default pack, 155 findings) a cold scan took 3 250 ms with 1 436 ms of
  lowering; the warm scan took 2 199 ms with 518 ms of lowering, 153 hits,
  0 misses, and the same 155 findings. Editing one file gave 152 hits and
  1 miss. A companion template still bypasses the cache, because it adds a
  second source to lower. The store is off unless a caller constructs one; the
  CLI has no flag for it yet.
- **Public read-only SVFG traversal (#264).** Added `Svfg::nodes`,
  `Svfg::node_count`, `Svfg::successors`, `Svfg::predecessors`,
  `Svfg::edge_class`, and promoted `Svfg::edge_count` and
  `NodeKey::instruction` to `pub`. Missing keys yield empty iterators.
- **Structural equality for `Svfg` and `SvfgNode` (#265).** Implemented
  order-independent `PartialEq` and `Eq` on `Svfg` and `SvfgNode`.
- **Versioned `svfg/v1` export (`SvfgArtifact`, `EdgeClass`,
  `SVFG_SCHEMA_VERSION = 1`, `IR_FINGERPRINT`) (#259).** `Svfg::to_artifact`
  exports a canonical, fixed-width `u32` artifact with magic `"FSVFG\0"`,
  `IR_FINGERPRINT`, source spans, sorted nodes, and typed edges (`DefUse`,
  `IntraInstr`, `Mem`, `Heap`, `BufferBuiltin`, `ParamIn`, `ParamOut`,
  `Receiver`, `Suppressed`). `SvfgArtifact::to_bytes` / `from_bytes` reject
  magic, schema version, and fingerprint mismatches with named
  `SvfgArtifactError` variants.
- **Whole-program graph artifact (`ProgramArtifact`, #260).**
  `ProgramSvfg::to_program_artifact` exports the interprocedural graph in the
  same `svfg/v1` envelope (`PROGRAM_MAGIC "FPGMG\0"`,
  `PROGRAM_SCHEMA_VERSION`, `IR_FINGERPRINT`): `functions[]` with file,
  `signature_hash`, node range, `TaintSummary` and per-call-site resolution
  state, `nodes[]` with a function index, and typed `edges[]` that add
  `ParamIn`, `ParamOut`, `Receiver`, `HeapCross` and `Closure` to the local
  classes; a receiver edge keeps `Receiver` even though it ends at a formal
  parameter. Suppressed pass-through edges stay in the artifact labelled
  `Suppressed`, and `suppressed_edges_excluded` says the walker skips them, so a
  consumer rebuilds the exact edge set of the backward engine.
  `ProgramArtifact::size` reports nodes and edges by class, matching the
  `scan` graph-size telemetry. Pinned bytes:
  `frensense-engine/tests/fixtures/svfg-program-v1-two-fn.pgm`
  (`FRENSENSE_WRITE_PROGRAM_FIXTURE=1` regenerates).

### Fixed

- **Container elements survive copying calls (#107, #197).** `map`, `filter`,
  `slice`, `concat`, `flatMap`, `toSorted`, `toReversed`, `sort` and `reverse`
  return a new container, so an element read of the result (`qs[0]`) matched no
  store and the flow stopped there. The SVFG heap pass now answers a read from
  the container the elements came from, following SSA copies and chains of
  calls. `[req.body.payload].map(x => x)`, `.filter(..)` and
  `[req.query.q].map(x => "SELECT " + x)` now report, while a literal element
  stays clean. The `probe_06_array_map_transform` blind-spot probe is enabled.

- **An inline callback keeps its argument slot.** A function value passed
  straight into a call (`xs.map((n) => "SELECT " + q)`) has no operand of its
  own: extraction moves its body into a dedicated IR, so the argument vanished
  and the call lowered one argument short
  (`CallVirtual { method: "map", args: [] }`). The call graph had no callback
  to resolve, the callback's result never reached the call's destination, and
  the flow was lost: `exec(qs[0])` read clean (#197, JavaScript form). The slot
  now holds the extracted IR's name, the same reference a callback passed by
  name already used, through one shared rule
  (`ir::lowering::positional_fn_name`) that the extractor and the call lowering
  both call. On the reproduction the whole-program graph gains the callback's
  `ParamOut` edge into the call destination, its `Receiver` edge from the
  array, and its `Closure` edge from the capturing scope; the scan reports
  `taint.command-injection` where it printed nothing, and a callback that
  returns a constant stays clean.
- **Canonical `Svfg` serialization (#266).** `Svfg`'s `Serialize` /
  `Deserialize` impls now encode a decoupled canonical DTO sorted by
  `(block, instr, var)` and `(from, to, class)` with one record per edge
  instead of emitting duplicate `successors` and `predecessors` hash sets.

## [0.16.0]

### Added

- **`ScanResult::knowledge_gaps`, `scan::knowledge_gaps`, `scan::KnowledgeGap`.**
  A fully traced scan's remaining blind spot, in one list: the callees the
  backward walk met with no analysed body and no vocabulary fact, where it
  either flowed through the call (assuming the result carries its arguments)
  or stopped at it. Only the `passed-through` and `external-call` cut sites
  count - a global, a parameter with no caller and a pointer dereference
  describe the code, not missing vocabulary. Deduplicated by callee and site,
  so a complete scan can report what it could not conclude for want of a fact
  a rule bundle can teach.
- **`telemetry::REPORT_SAMPLE`.** How many entries a human report samples
  from a bounded list: the busiest unmatched callees
  [`TaintFunnel::top_unmatched`](crate::telemetry::TaintFunnel::top_unmatched)
  returns, and the first undecided sink sites the CLI summary lists. The
  constant existed privately for the funnel; it is public now so the summary
  reuses one explained bound instead of carrying a number of its own.

### Fixed

- **Call-graph cycles keep their pass-through edges.** The summary pass
  previously ran once in DFS post-order and suppressed conservative
  `arg -> result` pass-through edges as soon as any callee had a summary, so
  a cycle member could hold a stale `false` while a sibling had none and let a
  caller delete a sound over-approximation. `ProgramSvfg` now condenses the
  call graph into strongly connected components (iterative Tarjan), iterates
  each component to a bounded fixpoint, marks cycle members
  `TaintSummary::partial`, and suppresses pass-through edges only when every
  resolved callee has a complete (non-partial) summary.
- **A tuple assignment binds each name to its own element.** `a, b = q, "x"`
  lowered the whole right side once and bound the same value to both targets,
  so both names read the last element (`"x"`) and `a` never carried `q`. Every
  query below `a` went unreported (issue #196, measured on
  `a, b = request.args.get("q"), "x"` before `conn.execute("SELECT " + a)`).
  A literal tuple now binds element by element when the arity matches; a right
  side that is a call (`a, b = get()`) still binds the call's result to every
  target, because the result is one value that unpacks.
- **A returned tuple carries the taint of every element.** `return a, b` kept
  only its last element, so `a, b = get()` with `get` returning
  `request.args.get("q"), "x"` lost the taint before the caller unpacked it.
  The return value is now the join of its elements, the may-taint reading of
  "one of these".
- **A comprehension evaluates its element.** `[f(q) for _ in range(2)]` was not
  lowered at all: the element expression was dropped, so the list carried no
  value and `qs[0]` below it was clean (issue #197's Python case, measured on
  `qs = ["SELECT " + q for _ in range(2)]`). The comprehension now binds its
  `for` clause targets and builds a one-element array from the element
  expression. The JavaScript `.map` form of the same issue is not fixed.

### Removed

Narrowed internal helpers and intermediate DTOs from the public surface (since
`0.11.0`) to what frontends actually call:

- `analysis::taint::engine::{CutSite, SinkFindingBuilder::{cut_sites, sink_span, suppressions}}`
  and `analysis::value::Value::{interval, join}`
- `checks::memory_summary::MemorySummaryRegistry::{consumes_params, return_capacity, returns_fresh}`
- `debug_flags::{DebugFlags::get, rss_kb}` and `dbg_trace!`
- `ir::{TEMPLATE_SINK_CALL, function::{BasicBlock::phis, Instruction::dest, Phi}, lowering::context::LoweringContext}`
- `scan::{PreparedProgram::files, ProgramBuilder::add_file, prepare}`
- `telemetry::PARTIAL_SAMPLE`
- `analysis::taint::facts::FactTable::{add_class_scoped_sanitizer, is_sink_call_scoped, propagator_blocks_receiver, qualify_sink_base_kinds, qualify_sink_role, sanitizer_classes}`

## [0.15.0]

### Added

- **`HintKind::BenignMember`: request members that are framework plumbing.**
  A request parameter is a source as a whole, which is what keeps a value the
  middleware parks on it (`req.customPayload = req.body.data`) flowing into the
  next handler. The framework also hangs its own objects off the same request,
  and reading one of those is not reading the caller: Express runs
  `Object.setPrototypeOf(req, req.app.request)` for every request, and `req.app`
  is the application. The vocabulary now names those paths
  (`FactTable::benign_member_hints`) and the walk drops the container edge when
  a read lands on one, leaving stores into the request untouched. Wire change:
  `BUNDLE_VERSION` 12 and a new `FACT_VOCABULARY_FINGERPRINT`.

### Fixed

- **`http.Redirect` and `ExecuteTemplate` arm their target, not their writer.**
  Left on the name-only all-args layout, `ResponseWriter` (slot 0) counted as
  a redirect target and as a template name, so gin's own renderer and its
  trailing-slash handler read as open redirects and template injection.
- **`argv` is not remote input.** A command line is the invocation, chosen by
  whoever runs the program, so `argv` reaching `fopen`/`strcpy` is a CLI tool
  doing its job - every one of zlib's nine findings was minizip, untgz, zran or
  testzlib, tools whose operator *is* the user. `getenv`, `fgets`, `scanf` and
  `stdin` stay sources: those channels the program does not choose.

## [0.14.0]

### Fixed

- **Short-circuit operands are control flow, not arithmetic.** `a && b` and
  `a || b` were lowered by evaluating both operands in one block, so a call or
  an assignment on the right ran unconditionally in the IR, and an assignment
  inside one did not bind its declared variable. Measured on zlib: `gzdopen`
  (`if (fd == -1 || (path = malloc(..)) == 0) return NULL; ...; free(path);`)
  and `log_recover` were reported as leaks, and `pufftest`'s `realloc` failure
  path as a double free - none of which the source can do. An operand with a
  side effect (a call, an assignment, an update) now lowers to a branch, the
  way the source evaluates it.
- **A short-circuit condition is branched per operand.** `if (ok || (p =
  malloc(n)) == 0) return;` merged both operands into one value, hiding the
  null test behind a phi, so the allocation looked live on the failure path.
  The condition now branches operand by operand and every guard stays an edge.
- **Object-level authorization reads lookup keys from arguments only.** The
  receiver was treated as the request-supplied key, so a slice accessor
  (`handlers.Last()` in gin) and an iterator search
  (`protocols.into_iter().find(..)` in axum) read as request-keyed object
  loads. 25 such findings disappeared from the curated CVE corpus with no
  recorded detection lost, and the nine authorization probes still fire.
- **`setPrototypeOf` arms its prototype argument (slot 1), not its target
  (slot 0).** Re-parenting a framework object (`Object.setPrototypeOf(req,
  this.request)` in Express) is not pollution: only the prototype is
  attacker-controlled.

## [0.13.0]

### Added

- **The route join reads built paths, not only constants.** A client path is
  now resolved through the IR - assignments, `concat` chains and every string
  folding the lowering already does - so `axios.get("/api/users/" + id)` and
  `` fetch(`/api/users/${id}`) `` are joined as *patterns*: fixed text stays
  literal and each interpolated part becomes a wildcard segment. Previously
  only a flat string literal could be a request, so the common case (a client
  that builds its URL) was invisible.
- **Options-object requests join without vocabulary support.** A call that
  hands its client `{ url: "/api/users", ... }` - the shape every generated
  OpenAPI SDK uses - is a request even when the callee is not in
  `FactTable::http_clients`, because the explicit `url`/`uri` key with a local
  absolute path is itself the evidence. A `method` field, when present, wins
  over the callee's verb. `path` is not read: client-side routers take
  `{ path }` too.
- **Router mount prefixes are evidence.** `Evidence::mounts` carries the
  prefixes a program declares (`include_router(..., prefix="/items")`,
  `APIRouter(prefix=...)`, `Blueprint(url_prefix=...)`, `app.use("/api", r)`,
  `r.Group("/v1")`), merged like the rest. A route registered at a router root
  (`/`, `/{id}`) - which names none of its own prefix and may be mounted by a
  file this program never sees - is offered once per declared prefix before the
  tail rule applies. The candidate set stays bounded by what the project
  writes, so a request still has to carry that literal to match.

### Changed

- **Mixed object literals keep their keyed fields.** An object literal with a
  spread (`{ ...defaults, url: "/api/users" }`) is still collapsed into one
  variable - the spread's contents are unknown - but the fields the literal
  itself writes are now stored on that variable, so reading `.url` back sees
  the literal's value instead of the union of every child.

## [0.12.0]

### Added

- **Cross-runtime route join (`http_boundary_unmatched_route`).** A new fact
  kind, `LanguageHttpClient`, carries the client-call vocabulary per language
  (`fetch`, `axios.get`, `requests.post`, `http.Get`, `reqwest::get`, ...),
  and `FunctionIR::route_paths` carries each handler's served routes as
  `"METHOD /pattern"` (static routes included). Every `ScanResult` reports
  the evidence its program contributes, and the CLI joins the merged evidence
  of all per-language groups once, so a request in one runtime is checked
  against the routes of every other. A route mounted under a prefix the scan
  cannot see is still reached through its tail. It is `Hygiene` tier, joins
  only literal same-origin paths, and stays silent when no program serves
  anything.
- **Object-level authorization check (`authz_object_access_unproven`,
  `authz_object_access_contradicted`).** Broken object-level authorization
  (OWASP A01, CWE-639) has no dangerous sink and no untrusted value reaching
  one, so a value-flow walk is silent on it by construction. The new check
  asks the question the fact table can answer: for every object finder in
  `FactTable::idor_finder_sinks` whose key is request-derived, it requires
  either an owner-scoped query (`findOne({ _id: id, userId: req.user.id })`)
  or a guard that compares the record's owner field with a principal
  (`auth_guard_hints`) and dominates every use of the record. A guard that
  compares the owner against *request* data - both sides caller-controlled -
  is reported separately as contradicted (CWE-863). Both rules ship rule
  cards, and both are gated on the vocabulary: a language whose pack declares
  no finder sinks makes no claims.
- **Route-declared path parameters are sources.** `app.get("/users/:id", h)`,
  `@app.route("/users/<int:user_id>")`, `@app.get("/items/{item_id}")` and a
  reference to a named handler now record their path parameter names on the
  handler IR (`FunctionIR::route_params`), and the source predicate treats a
  parameter carrying one of those names as attacker-controlled. Before this,
  only parameters named like a request object were sources, so the classic
  path-parameter injection - `def get_user(user_id): cursor.execute(... +
  user_id)` on `@app.route("/users/<int:user_id>")` - had no taint root at
  all. The Python pack also gained the Flask/FastAPI/blueprint route
  patterns that make those registrations visible.
- **Route coverage for NestJS, Next.js, gin/echo/chi/fiber and Flask.**
  Decorator registrations now match whether or not the callee carries an `@`
  sigil, which is what made NestJS's `@Get(":id")` unreachable before (the
  pack pattern started with `@`, the lowered callee never does). Go gained
  the receiver-qualified router forms (`r.GET`, `e.GET`, `app.Get`,
  `router.Get`), and Next.js - which routes by directory shape rather than by
  a call - declares its segments from the route file's path
  (`app/api/users/[id]/route.ts`, `[...path]`, `[[id]]`, `pages/api/[id].ts`)
  on the exported verb handlers.
- **Finder and principal vocabulary for Python, Rust and Go.** `filter` /
  `filter_by` / `get_object_or_404` / `find_one` (Django, SQLAlchemy,
  MongoEngine), `find_by_id` / `find_one` / `find` (SeaORM, Mongo driver,
  Diesel) and `First` / `Take` / `Last` / `Find` / `Delete` (GORM) now carry
  identity keys, so the relational check and the taint IDOR class cover four
  languages instead of one. The auth-guard hints gained the Python spellings
  (`request.user`, `g.user`, `current_user`). C declares none on purpose:
  no C ORM defines portable finder names, so a pack-level list would claim
  every keyed lookup; a bundle can supply them per codebase instead.

## [0.11.0]

### Changed

- **Large fact, graph, and test modules are split by responsibility.**
  Learned-fact wire types, identity extraction, and table application now live
  separately; module-path resolution and call-graph construction are isolated
  from their graph data types. The oversized taint and package-origin test
  files are grouped by behavior. These were ratchet hotspots, and the changes
  preserve finding behavior, serialized variant order, and public paths.
- **Large learned-fact tables install without repeated linear dedup scans.**
  Bundle policy/check candidates previously searched all already-installed
  facts for every insert, and sanitizer qualification walked every installed
  sanitizer for each fact; language-scoped sink roles were likewise searched
  for every sink slot. Indexed batch insertion and keyed scope/role lookup keep
  bundle application proportional to facts and scopes while preserving
  provenance precedence and sanitizer isolation. Across both bundle and
  engine-side changes, the 1,230-case OWASP Python run with 5,000 learned
  facts fell from 389s to 207.5s (about 47% faster) with identical scan
  results.
- **Package-qualified policy triggers now reject ambiguous bare call origins.**
  A policy carrying `package: Some(...)` requires the trigger call to be
  resolved through the file's import table or an exact qualified package
  prefix. This prevents an unrelated local call that merely shares a learned
  bare method name from firing a framework policy. Learned policy/check facts
  also identify themselves in result parameters so consumer reporting can
  separate policy output from security and health output.


## [0.10.0]

### Breaking

- **The forward-analysis plumbing is no longer public.**
  `analysis::forward::{bindings, edges, predicates, summaries}` and the
  internals of `checks::leak` are `pub(crate)`, and `SinkFinding::alert`
  narrows with them: no workspace crate, doctest or documented consumer
  reached those paths, and `unreachable_pub` allows narrowing rather than a
  re-export (AGENTS.md §7.1). A narrowed surface takes the middle number.

### Changed

- **Each check and its tests are one module directory.** The checks were flat
  `checks/<name>.rs` files with a separate `<name>_tests.rs` sibling, and
  several had grown past the 500-line ceiling the repository's file-size
  ratchet enforces. Every check now owns `checks/<name>/` with its tests beside
  it, and the four largest (`guard_bypass`, `leak`, `oob`, `policy`) split by
  responsibility: guard/allowlist vs credential policy, the leak lattice vs its
  transfer functions, the overflow lattice vs the check driver, and policy
  triggers vs requirement evaluation. `learned` and the language-keyed fact
  installer (`analysis::taint::facts::config`) split the same way. No rule,
  vocabulary or public signature changed.

### Added

- `SanitizerFact::sanitizes_args` is enforced by the guard map. The field was
  published but ignored at every construction site, so `"all arguments and
  the receiver"` was the only reachable reading. A fact that declares slots
  now validates a value only when it reaches the guard call in one of them:
  a fact proven for `check(allowlist, value)` (slot 1) no longer clears the
  argument it does not inspect, and taint arriving there still reaches its
  sink. The empty set keeps the legacy reading, so every in-tree producer
  (spec seeding, language packs, bundles) behaves exactly as before.
- `FactTable::qualify_sanitizer`: apply a sanitizer's class scope and its
  declared argument slots in one call, onto every installed copy of the fact
  (a class-scoped fact is stored once per class). Bundles publish the slots
  in their payload's `sanitizer_args` table (format v9) because no wire fact
  variant carries them.
- `sanitizes_args` is honoured by **transform** (non-guard) sanitizers too. A
  transform fact's cut used to be its whole result node, so the call read as
  neutralising everything it was handed and the slots had nothing to say.
  Declared slots now move the cut onto the incoming argument edges: the call
  neutralises the values that enter through the slots it names, an unlisted
  argument keeps its edge, and taint arriving there still reaches its sink.
  The walk reports this as the `"sanitizer-args"` cut reason so `--explain`
  distinguishes it from a whole-node cut, and an empty set keeps the legacy
  result-node reading.

### Fixed

- A component's template skips the binding channel when its spec reports
  writes but no analysis-only expressions. The harness only treated a file as
  an inline template (`template_bindings` in scope) when
  `template_expressions` was non-empty, and a Svelte component has only
  `template_writes`. `SvelteSpec::template_bindings` therefore never reached
  the lowering, so a module binding the script filled in a function
  (`let html = ''; function load() { html = req.query.q }`) stayed `''` at the
  template write. A write now counts as a template too, so the reported
  bindings are appended after the script body and the write reads the assigned
  value. Angular behaviour is unchanged: its inline templates have
  expressions, and an external template's fields arrive as the companion set.
- Dispatch resolution no longer reads a file qualifier as a class. Lowered
  names are file-qualified (`app.ts::main`), and splitting such a name on `.`
  fabricated a class `app`, which made the unknown-receiver arm unreachable for
  every top-level function in a file whose name contains a dot: a call like
  `client.missing()` then bound to any program function merely named `missing`
  and the site stopped being reported as external. The enclosing class now
  comes only from the part after the file qualifier, and only when that part is
  a qualified method name (#193).
- A finding whose function has no file entry, or whose file has no source
  text, was dropped without a trace when results were located. They are now
  counted in `ScanTelemetry::suppressed` under the new reason
  `telemetry::UNLOCATED_FINDING` (`"unlocated-finding"`), so every sink and
  checker finding is either located or counted (#173). Locating is split into
  `locate_findings` / `locate_checker_findings`, with tests that force the
  unlocated cases.

## [0.9.1]

### Added

- Class-scoped sanitizers. A sanitizer fact can be scoped to the sink classes
  it was proven to defeat (`inj.sql`, `net.ssrf`, — `*` is a wildcard), and it
  then only clears taint for a sink of one of those classes. `SinkFinding`
  gains `suppressions` (`SanitizerSuppression`): the bundle fact that silenced
  each argument and the classes it was proven for, so `--show-suppressed` can
  audit what hid a finding.
- `FactTable::add_class_scoped_sanitizer`, `FactTable::scope_sanitizer`,
  `FactTable::sanitizer_classes` and `CLASS_SCOPED_SANITIZER_PREFIX`: class
  scope is installed on the published `scoped_sanitizer_facts` map under the
  reserved `class:<id>` key, so the published fact types (`SanitizerFact`,
  `PolicyFact`, `LearnedFactEntry`) keep their existing shape and no wire
  variant was added.
- Guard-style sanitizers are class-aware: a guard proven for `net.ssrf` no
  longer validates an `inj.command` sink reached on the guarded branch.
- Config-declared sinks (`TaintConfig::sinks`) resolve their class from the
  call name when no vocabulary label exists, so class matching also covers
  sinks a consumer declared itself.

### Changed

- `FactTable::sanitizer_fact_scoped` also resolves class-scoped facts (an
  origin-gated class scope stays inert until import resolution confirms its
  package). `FactTable::sanitizer_fact` keeps its universal-only reading.

### Fixed

- A guard-style sanitizer that silenced a sink now records a
  `SanitizerSuppression` on the finding, as a call-style sanitizer does, so
  `--show-suppressed` names the bundle fact behind a guard cut. Before, the
  guard cut the walk and left no trace, which made a poisoned guard invisible
  to the audit this release added.

## [0.9.0]

### Added

- `TaintFunnel` (`ScanTelemetry::funnel`): measured call-site accounting for the
  taint phase — `calls_examined`, the three skip reasons, `not_a_sink` and
  `sink_calls`. The counters partition every call the analysis looked at
  (`calls_examined = skipped + not_a_sink + sink_calls`), so a scan can say how
  much of its input never reached the sink matcher: a large `not_a_sink` is
  vocabulary the engine never walks.
- `TaintFunnel::unmatched_callees` / `record_unmatched`: the callees the sink
  matcher ran on and rejected, with how often each was called, so a large
  `not_a_sink` can name the vocabulary behind it instead of only counting it.
  `top_unmatched` returns the busiest eight in a stable order; the tracked list
  is bounded at 32 distinct names, and calls past that bound still land in
  `not_a_sink`, so the partition is unaffected.
- `GraphSize` (`ScanTelemetry::graph`): functions, value-flow nodes, edges and
  cross-function edges of the program the taint phase walked, counted from the
  graph it actually built rather than inferred from the input.
- `CutSite::kind` `"passed-through"`: an external call with no analysed callee
  whose result the backward walk still followed into its arguments. It records
  an assumption rather than a stop (the library might sanitise, or might not
  carry them), so a silent verdict can name the call that hid the missing
  source. Pass-throughs keep their own budget, so a long chain of them can
  never displace the stop site that decided the verdict.
- `Instruction::dest`, `Instruction::mem_out` and `Instruction::defs`: the single
  definition of which variables an instruction defines. Both matches are
  exhaustive, so a new instruction kind has to be classified.
- `Instruction::StoreField::span`: the byte range of the expression that
  performs a property write, so a sink reported on a store points at the
  statement the user fixes instead of the stored value's definition.
- `Debug` for the language spec structs, `LanguageRegistry`, `CheckContext`,
  `CheckRegistry`, `LoweringContext`, `GuardMap` and `CtxLink`, required by
  the `missing_debug_implementations` lint.

### Changed

#### Dependencies

- **Requires `frensense-lang` 0.8.2.** The lowering calls the placement
  vocabulary that crate added (`LanguageSpec::jump_kind` and the rest of the
  node-kind queries), but `0.8.1` on crates.io predates it. A `^0.8.1`
  requirement let `cargo publish` verify this crate's tarball against that
  older upload, where the build failed with 80 errors and the release stopped
  before uploading anything. The requirement now names the version that has
  the API; no engine code changed.

#### Build hygiene

- **The crate compiles without unused-import warnings.** Six `pub(crate) use`
  re-exports in `checks/uaf/mod.rs`, `checks/mod.rs` and `ir/lowering/mod.rs`
  were leftovers of earlier module splits: every consumer already imported
  `free_slot`, `must_out`, `FreeSite`, the two walker caps, `LValue`,
  `CheckRegistry`/`NonDataflowCheck`/`default_registry` from the module that
  defines them, so the re-exports only existed to be re-exported. Removed; the
  public surface and every call path are unchanged.
- **Dead crate-internal helpers are gone.** Twelve `pub(crate)` items that no
  path reached are removed: `ScopeId`, `BackwardTaintEngine::capture_paths`,
  `FactTable::label_for_call`, `Value::is_const`,
  `MemorySummaryRegistry::insert`,
  `ModuleAliasResolver::build` (the ref-taking `build_from_refs` is the one
  `ProgramBuilder` calls), `Svfg::nodes_where`/`param_nodes`,
  `SSABuilder::work_used`, `Cap::recorded`, `CallTarget::External` with its
  `is_external` gate (nothing ever constructed the variant, so
  `has_internal` is now just "the site resolved at least one target"), and
  the `DiagnosticSink` seam with `CheckContext::diag` (the trait documented
  that no check called it; safety caps already reach `truncations` through
  `telemetry::Cap`). No analysis code changes: every removal was
  unreachable from the crate's own entry points.
- **Test-only helpers are compiled only for tests.** Fifteen crate-internal
  items the library never calls are now `#[cfg(test)]`: the
  `without_suppression` analysis mode, `LearnedFactEntry::wire_index`,
  `FactTable::role_for_call`/`is_sink_call`, `dedup_by_shape`,
  `check_all`, `check_credentials`,
  `CheckRegistry::from_slice`/`len`/`is_empty`, `FunctionIR::push_phi`,
  `SSABuilder::with_budget`, and `PreparedProgram::exports_of` /
  `module_items_of` / `imports_of`. Their unit tests exercise them exactly as
  before; the library build no longer carries them. Two doc links that
  pointed at cfg(test) items became plain code spans so rustdoc stays clean
  under `-D rustdoc::broken_intra_doc_links`.
- **Two dependencies the library never used left the library build.**
  `bincode` was reached only from tests (the library itself needs serde's
  derives), so it moved to `[dev-dependencies]` and `serialize` is
  `["dep:serde"]`; `tree-sitter-html` selected a grammar crate
  `frensense-lang` has no HTML provider for, so the `html` feature remains as
  an empty compatibility feature instead of pulling it. Measured with
  `cargo hack check -p frensense-engine --each-feature`: no source warnings
  under any feature combination, and `cargo check --all-features` no longer
  reports the two unused-dependency warnings.
- **The last dead test helper is gone.** `default_pack_table` had no caller
  (`seeded_tables` decodes the default pack itself), so it no longer warns in
  the test build; `default_pack_entries` documents the engine↔packgen byte
  edge in its place.

### Fixed

- **Multi-hop barrel file and re-export resolution depth.** `MAX_REEXPORT_RESOLVE_DEPTH`
  is increased from 6 to 12, resolving deep barrel chains without cycles. Multi-barrel
  wildcard exports (`export * from ...`) within the same file now search all declared
  barrels sequentially via `barrel_map: FxHashMap<String, Vec<String>>` rather than
  overwriting previous wildcard entries.
- **Polyglot tree completion telemetry.** In polyglot repositories containing unsupported
  files alongside supported sources, `telemetry.is_complete()` no longer demotes successful
  scans to `Partial` when `input.scanned > 0`, and unsupported files are not logged as errors.
- **Reporting gate exclusion for clean and sanitized outcomes.** In `runner.rs`,
  `result.located` counts `not_reportable` drops only for `BackwardVerdict::Vulnerable`
  findings that fail reportability, preventing safe files from incorrectly reporting
  `{N} dropped at the reporting gate`.
- **A library object built by a call keeps the state written into it.**
  `configparser.ConfigParser()` and `io.StringIO()` are constructed by a call,
  not an `Allocate`, so the container-fill edge had no target and the store was
  dropped: the value passed to `set(...)`/`write(...)` never reached the object,
  and the reader that returns the accumulated state (`get`, `getvalue`) walked
  back into a clean value. The fill edge now falls back to the object's def
  site, and the mutator set covers `set`/`write` alongside the collection verbs.
  A literal-keyed store (`conf.set(s, k, v)`, `m.set(k, v)`) records the field
  its key names, and a literal-keyed read (`conf.get(s, k)`, `m.get(k)`)
  resolves through that edge alone, so `get(s, kA)` no longer reports the value
  stored under `kB`: the receiver's blanket pass-through is suppressed for that
  call, while an unkeyed read (`d.get(variable_key)`) keeps it. Measured on the
  1,230-case OWASP suite (`benchmark_scorecard.json`): TP **172 → 189**, FN
  **280 → 263**, FP **32 → 20**, TN **746 → 758**, score **0.339 → 0.392**
  (TPR 38.1% → 41.8%, FPR 4.1% → 2.6%).
- **An inline delimiter escape is a sanitizer for the delimited-string sinks.**
  `value.replace("'", "&apos;")` is the standard way to make a value safe for a
  quoted XPath/SQL/HTML literal, but `replace` propagated taint and nothing
  recognised the idiom, so the escaped value still reported expression
  injection. A `replace`/`replaceAll` whose removed literal is a guard-denylist
  token now neutralizes Execution, Xss and Response flows only: the delimiter
  provably cannot appear in the result, while path, URL and deserialization
  sinks are unaffected because they are not delimiter-sensitive.
- **A sink call whose data argument is a literal is still a recognized sink
  site.** `os.system("echo hi")` only contributes its receiver triplet to the
  backward walk, and a clean receiver is deliberately not reported, so the
  call left no finding at all: `ScanResult::located` (and therefore the CLI's
  `Sink Sites`, MCP's `analysis.coverage.sink_sites` and `--explain`) counted
  the file as containing "no sink site the engine models" even though the
  engine had matched the call. A matched site now keeps a `Clean` record with
  the `value-const` cut reason when nothing else was recorded for it, so
  coverage is a verdict about recognition rather than about reportability.
  Measured on the repro: `Sink Sites` **0 → 1**, `Not Recognized` **1 → 0**,
  `--explain` goes **silent → one `clean` entry**, and advisories are
  unchanged (a non-vulnerable record is still dropped at the reporting gate).
- **A quoted subscript names the same field as the bare key.** Member access
  took the property node's source text verbatim, so a quoted subscript kept its
  delimiters: `cmds['a']` lowered to `LoadField field: "'a'"` while the object
  literal stored `a`, no store matched the load, and
  `exec(cmds['a'])` over `const cmds = { a: "ping " + host }` was reported
  `Clean` with 0 findings (issue #95). The read and the lvalue write path now
  pass the text through `ir::function::strip_quotes`, so `cmds['a']`,
  `cmds["a"]`, `{ "a": … }` read with `['a']`, and `m['k'] = v` all agree with
  the store-side key; computed indexes (`cmds[k]`) still lower to
  `LoadElement`. Measured on the repro: **0 → 1 finding**, and the five
  spelling variants (`.a`, `['a']`, `["a"]`, `[k]`, quoted store) each report
  once.
- **A method sink's receiver is no longer reported as an argument.** The
  backward walk explores a virtual call's receiver as slot `usize::MAX` and
  reported it whatever the verdict, so every all-args sink over-counted
  `findings`/`located` by one `Clean` entry per call, and an Express
  handler's `res.write("hello")` reported `No findings (1 site(s) undecided)`
  because `res` is a parameter with no caller. A tainted receiver still
  reports - `new AdmZip(req.files.importData)` hands its data to
  `zip.extractAllTo(..)`, whose own arguments are literals, and
  `constructor_arguments_taint_the_result` pins that flow - but a clean or
  undecided receiver is no longer a finding. Measured on the issue repros:
  the handler goes **1 undecided → 0 findings**, `res.write(req.query.q)`
  stays **1 finding**, and `SinkSignature::all_args` reports the same slots as
  `with_args`. The backward walk also moves into `walk/explore.rs`,
  `walk/origin.rs` and `walk/sink.rs` (1,612 lines → 324 + 412 + 290 + 624);
  clippy's `too_many_lines` count is unchanged by a file split (it is per
  function), so the two remaining long bodies are the next cut.
- **A property assignment is a sink.** `el.innerHTML = user`, `el.outerHTML`
  and `document.getElementById("x")!.innerHTML` reached no sink: the sink
  matcher only looked at calls, so a DOM sink written as a field store was
  dropped without a word. A `StoreField` whose field names an armed sink now
  matches with the stored value in slot 0 and is explored through the same
  argument walk a call uses. Measured on the reported shapes: `innerHTML`
  **0 → 1** finding (XSS), `outerHTML` **0 → 1**, while
  `el.innerHTML = "<b>static</b>"` stays clean.
- **A property-sink finding points at the write.** A store recorded no byte
  range, so such a finding could only be pinned to the stored value's
  definition. `Instruction::StoreField` now carries the write's span - the
  assignment, its member target, or the JSX attribute - and the finding
  reports there: `el.innerHTML = user` is reported on its own line instead of
  the line that bound `user`.
- **JSX attribute values reach sink matching.** JSX had no lowering, so
  `<div dangerouslySetInnerHTML={{ __html: html }} />` lowered to an opaque
  node and no finding. A JSX element now lowers to a props object with one
  spanned store per attribute (`<div title={t} />` is `props.title = t`), so
  `dangerouslySetInnerHTML` fires on the attribute. Measured: **0 → 1**
  (XSS), while `__html: "<b>static</b>"` stays clean. Attribute names with no
  sink entry (`href`, `src`) still report nothing: the vocabulary, not the
  lowering, is what they are missing.
- **An assignment to a destructuring pattern binds its names.** `({ a } = rhs)`
  and `[a, b] = rhs` are the declaration form with the names already bound,
  but `visit_assignment` read the pattern as an lvalue, found none, and
  dropped the store, so the name stayed an undefined variable and the value
  never reached the sink. A pattern target now lowers through the same
  `LoweringContext::bind_pattern` the declaration form uses. Measured on the
  reported shapes: object pattern **0 → 1** finding (code injection), array
  pattern **0 → 1**, while `({ a } = { a: "safe" })` stays clean.
- **A nested destructuring pattern keeps the name of each part.** `{ body: {
  name } }` is the flat form written twice (`const { body } = x; const { name }
  = body`), but the intermediate part was an anonymous temporary, so name
  vocabulary never saw it: a variable named `body` is the request body, and
  hiding that name left a bare `export function t({ body: { name } }: any)`
  `Undecided` while `const { body } = x; const { name } = body` was reported.
  The intermediate now records its part's name, so the two spellings agree;
  a part whose name is not vocabulary (`{ opts: { cmd } }`) still stays silent.
  Measured on the reported shape: **0 findings before, 1 (code injection)
  after**.
- **Destructured and rest parameters bind the names inside them.** `bind_params`
  bound one variable per parameter node and named it after the node's text, so
  `function run({ h }: Opts)` produced a single parameter named `{ h }` while
  the body's `h` was an undeclared variable: the caller's object never reached
  the sink. `...parts` bound as `...parts`, so `parts` itself did not resolve.
  A pattern now keeps its parameter slot (the call's argument still maps to it)
  and binds through the same `LoweringContext::bind_pattern` a destructured
  declaration uses: one `LoadField` per object member, one `LoadElement` per
  array position, and a rest element takes the whole value. The helper recurses
  through the load it just emitted, so nested patterns (`{ a: { b } }`,
  `{ body: { name } }`) - and the declaration form `const { a: { b } } = obj`,
  which used to bind a variable literally named `{ b }` - keep their flow.
  Measured on the reported reproductions: destructured parameter **0 → 1**
  finding (OS command injection), rest parameter **0 → 1** (code injection via
  `parts.join`), nested declaration **0 → 1**, while a literal argument
  (`run({ h: "localhost" })`) and an untainted rest call stay clean.
  A bare `export function t({ body: { name } }: any)` with no caller is still
  `Undecided`: an exported parameter is not a source by itself, which is a
  source-classification question and not a binding one.
- **Go parameters are bound, with their declared types.** `bind_params` read
  the C `declarator` field for every `parameter_declaration`, and a Go
  declaration has no such field - its shape is one `name` field per binding
  plus `type`. No Go parameter was recorded at all, so a handler body's
  `request.URL.Query()` referenced an undeclared name and
  `classify_param_taint` never received the `*http.Request` / `*gin.Context`
  type it classifies on. Grouped (`a, b string`) and variadic (`rest ...int`)
  names are one declaration each, sharing its type; the C and Go shapes are now
  resolved by which field the grammar emits. Measured on
  `func handle(request *http.Request)` reading
  `request.URL.Query().Get("cmd")` into `exec.Command`: **0 findings before, 1
  (OS command injection) after**, while a scalar parameter (`literal string`)
  stays a non-source.

### Removed

- **The forward taint engine is gone; the demand-driven one is the only
  detector.** `InterproceduralTaintEngine` (BFS from every source over local
  and cross edges) produced `SinkAlert`s in the same shape as the backward
  engine, but nothing outside its own tests ever constructed it: `scan` builds
  a `BackwardTaintEngine` over the same `ProgramSvfg`, and that engine adds the
  per-sink verdicts, guards and call-site context the BFS never had. Removed
  with it: the BFS, `local_successors`/`inter_successors`/`tainted_nodes`, its
  doc example, the "backward agrees with forward" oracle test, and
  `analysis/forward_tests.rs` (1,343 lines, 17 tests) — 19 tests in total, the
  engine suite going 581 → 562 with no change to any finding.
  `ProgramSvfg`, the call bindings, the cross edges and the bottom-up
  `TaintSummary` pass stay: `local_predecessors` reads the suppressed
  pass-through set, which is what keeps a sanitizing callee from leaking taint
  into the backward walk through its local pass-through edge.
- **Breaking:** `analysis::taint::context` (`ContextSensitiveTaintEngine`,
  `ContextualAlert`, `ContextStats`, `ROOT_CTX`, `CtxId`,
  `MAX_CONTEXTS_PER_FN`), 356 lines plus 483 lines of tests. It layered k=1
  call-site context sensitivity on the old forward engine, which production
  never constructs; the backward engine has its own call contexts and its own
  sibling-caller test (`call_site_context_separates_sibling_callers`).
- `check_all_with_graph` and `check_all_with_graph_scoped`, which had no caller;
  use `check_all_with_telemetry`.
- **Breaking:** the public surface now matches its consumers. 265 declarations
  that no crate outside `frensense-engine` names are `pub(crate)`, and
  `cargo public-api -p frensense-engine` drops from **4,481 to 3,264 lines
  (-27%)**, or 3,149 to 2,310 with `--omit auto-trait-impls`. Eight modules are
  crate-private (`ir::lowering::{control_flow,lvalue}`, `graph::steensgaard`,
  `checks::{int_overflow,noreturn,oob}`, `checks::uaf::{must_exec,uninit}`), and
  with them their internals: `InterproceduralTaintEngine` (the forward engine
  only tests ever constructed, the follow-up to the context-engine removal),
  `CheckRegistry`, `CheckContext`, `CheckScope`, `PackageScope`,
  `NonDataflowCheck`, `DiagnosticSink`/`NoopDiagnosticSink`, `Walker`,
  `CallGraph`/`CallGraphBuilder`/`CallTarget`, `Pair`/`PairCheck`/`FreeSite`/
  `Violation`/`CrossCtx`, `BufferInfo` and `LocId`.
  What stays public is what another crate actually reaches: `ProgramSvfg` and
  its fields, `FactTable`, `SinkFinding`/`SinkAlert`/`SinkFindingBuilder`, the
  check entry points and `scan`. The set was derived mechanically (name absent
  from every `.rs` outside the crate) and then confirmed by the compiler: each
  demotion a consumer needed returned as `private_interfaces`, `E0616`,
  `E0603` or `E0624` and was reverted. `cargo check --workspace --all-features
  --all-targets`, `cargo test --workspace --all-features`, the rustdoc
  `broken_intra_doc_links`/`private_intra_doc_links` gate and the clippy
  ratchet are green.
- 24 intra-doc links that pointed at now-private items became code spans, and
  one pre-existing unresolved link (`scan::ModuleResolution`) was fixed.

### Changed

- **The harness asks the spec for declarations, function values, call fields
  and names.** The extraction walk tested `lexical_declaration` /
  `variable_declaration`, `variable_declarator`, `arrow_function` /
  `function_expression`, `export_statement` and `call_expression` (plus its
  `function` / `arguments` fields) by name, and `function_name_of` hand-walked
  C's declarator chain. They now use `is_variable_declaration_statement`,
  `is_variable_declarator`, `is_function_value`, the `NodeRole::Export` and
  `NodeRole::Call` roles (field names included), and `function_name_node`.
  `harness.rs` contains no node-kind comparison, so the crate's grammar
  knowledge is now entirely behind `LanguageSpec`. No behaviour change; 575
  engine tests unchanged.

- **Match-arm evaluation asks the spec for patterns and literals.**
  `const_eval.rs` matched `pat.kind()` against `_`, `case_pattern`,
  `union_pattern`, `string`, `concatenated_string`, `integer`, `float`, `true`,
  `false`, `none` and `null`, and scanned for `"pattern"` children and
  `if_clause` / `match_guard` guards. The two state machines now match on
  `literal_shape` and the pattern queries (`is_discard_pattern`,
  `is_pattern_wrapper`, `is_alternative_pattern`, `is_match_pattern_node`,
  `is_match_guard`). `match_arm_pattern` is a free function, so it takes the
  spec explicitly. No behaviour change: the foldable literal set, the discard
  and alternative handling, and the "a guard makes the arm undecidable" rule are
  the same; 575 engine tests unchanged.

- **CFG construction asks the spec about shape, clauses and jumps.** The 23 node
  kind comparisons in `control_flow.rs` are gone: loop and branch bodies and
  conditions (`is_block_or_statement`, `is_loop_condition_node`,
  `is_branch_condition_node`, `is_containment_node`), switch and match clauses
  (`is_case_clause`, `is_case_alternative`, `is_match_statement`), the else arm
  (`is_else_clause`), break-target handling (`is_switch_like_node`,
  `is_jump_target_name`), preprocessor else (`is_preproc_else`), comment skips
  (`is_comment`) and the match-arm binder's two pattern shapes
  (`is_binding_pattern`, `is_structured_pattern`). `has_break_label` takes the
  spec explicitly because it is a free function. No behaviour change; 575 engine
  tests and the loop-shape differential test are unchanged.

- **Declaration and assignment lowering ask the spec for pattern and storage
  vocabulary.** `decl.rs`, `assign.rs`, `lvalue.rs` and `call.rs` named
  `storage_class_specifier`, `array_pattern`, `object_assignment_pattern`,
  `rest_pattern`, `pointer_expression` and `assignment_expression` directly.
  They now use `is_storage_class_specifier`, `is_array_pattern`,
  `is_assignment_pattern`, `is_rest_pattern`, `is_pointer_expression` and the
  `NodeRole::Assignment` role; the multi-target list test moved onto the context
  as `is_multi_target`, backed by `is_multi_target_node`. No node-kind
  comparison remains in those four files; 575 engine tests unchanged.

- **Expression lowering asks the spec about comments, strings, composites and
  JSX.** Every `child.kind() == "comment"` skip, the four-part string-folding
  test in `visit_literal`, the `object` / `array` split that picks
  `AllocationKind`, the JSX element/opening/children dispatch and the JSX
  attribute-value test are now `is_comment`, `is_string_expression` (kept behind
  the learned-facts `is_template_string` wrapper so a bundle can still widen
  it), `is_object_composite` / `is_array_composite`, `jsx_part` and
  `is_jsx_attribute_value`. `expr.rs` contains no node-kind comparison.
  No behaviour change; 575 engine tests unchanged.

- **`visit_node` dispatches on the language spec instead of grammar spellings.**
  The lowering's fallback arms compared `node.kind()` against
  `switch_statement`, the five `preproc_*` kinds, the four jump kinds and the
  three JSX element kinds. They now ask `is_switch_statement`,
  `is_preproc_conditional`, `jump_kind` and `jsx_part`; the JSX arm deliberately
  accepts only element, self-closing element and fragment, because an opening
  element or children run is lowered by its enclosing element and routing it
  here would duplicate every prop store. No behaviour change; the 575-test
  suite is unchanged.

- **The harness binds parameters through `frensense-lang`, not its own grammar
  tables.** `lower_one` read a hardcoded `parameters` field, walked C's
  `function_definition → declarator → function_declarator` chain by hand, and
  carried a table naming every grammar's parameter spellings
  (`required_parameter`, `typed_parameter`, `list_splat_pattern`,
  `parameter_declaration`, ...), plus a second table for the receiver. It now
  calls `function_params`, `param_bindings` and `is_self_parameter`; 142 lines
  of per-grammar vocabulary leave the engine, which no longer knows how any
  language spells a parameter. No behaviour change: the moved tables are
  verbatim and the IR-level tests
  (`go_parameters_are_bound_with_their_declared_types`,
  `destructured_parameters_bind_the_names_inside_them`) pass unchanged.
  `ir::lowering::kind_migration_tests` additionally pins every migrated query to
  the comparison it replaced by walking real parse trees for all five grammars.

- `CutSite` `"passed-through"` sites skip standard-library adapters (`iter`,
  `collect`, `map`, `map_err`, ...): they forward their operands by definition,
  so naming them buried the calls the engine genuinely has no model for.
  Detection never consults the filter; only the explanation is narrowed.

- Duplicate logic collapsed into one definition each (no behaviour change
  intended; engine tests unchanged and green):
  `FunctionIR::def_instruction` (3 copies, one of which only knew 6 instruction
  kinds), `graph::module::imports_for_function` (4 copies of the single-file
  import fallback), `NodeKey::instruction` (4 inline lookups),
  `facts::upsert_by_provenance` (7 inserts), lowering `jump_if_open` (11
  inline blocks), `read_modify` (compound assignment and `++`/`--` on fields
  and elements), `new_temp` (7 inline copies), and the doubled `CallPointer`
  fallback in call lowering.

- String-literal unquoting is one function (`ir::function::strip_quotes`,
  crate-private). The `policy` and `weak_hash` checks previously stripped the
  first and last byte of any literal that began with a quote character; they
  now strip only a matching pair, so a lone `"` or a mismatched `'a"` is left
  unchanged instead of being sliced (the lone-quote case could panic).
- Nine hand-written "what does this instruction define" matches (taint guard
  and walk, forward predicates, `guard_bypass`, UAF `uninit`, `leak`, SSA and
  SVFG construction) now call `Instruction::dest`/`defs`. The copies disagreed:
  the guard map ignored `Allocate`/`Dereference`/`Await`/`Yield`, `guard_bypass`
  ignored `Allocate`/`AddressOf`/`Dereference`, and `predicates` ignored
  `AddressOf`. All now cover every value-producing kind.
- Items that no external path could reach are now `pub(crate)`; no
  reachable public item changed.

### Fixed

- **Three safety caps stopped truncating silently.** `MAX_WALK_NODES` and
  `MAX_SCAN_NODES` in the UAF walker returned a partial answer with no trace,
  and the SSA work budget only set `analysis_incomplete` on the function (the
  report named the function but not why or how often). They now record
  `Cap::UafWalkNodes`, `Cap::UafCalleeScanNodes` and `Cap::SsaDegraded`, so a
  scan that dropped a free/use pair or lowered a function flow-insensitively
  says so in `truncations` instead of looking clean.
- **`FRENSdbg_CAPS` announces cap firings.** With the flag set, each cap
  prints one `frensense: cap fired: <id> - <effect>` line to stderr per scan
  (re-armed when the counters are drained), so a silently truncated analysis
  is visible in a debug run without adding a debugger or reading the cap
  sites. The flag is exposed as `DebugFlags::caps_enabled()` rather than a new
  field on the public `DebugFlags` struct.
- **The two learned-check evaluators now report where they disagree.**
  `LearnedChecks` (function-scoped: last-segment matching, a guard anywhere in
  the function suppresses) and `Policies` (program-scoped: the same facts via
  `PolicyFact::from_legacy`, import aliases, the guard must dominate the
  trigger) both consume `facts.learned_checks`, and the driver keeps the union
  of their findings. The paths are not equivalent: a qualified fact
  (`payments.runTool`) fires on a bare `runTool` only through the legacy path,
  while a non-dominating guard suppresses there but fires through the policy
  path. `FRENSdbg_CHECKS` prints `learned-check divergence (legacy only |
  policy only): <function> <rule> @<span>` for every such finding, and
  `checks/divergence_tests.rs` pins both directions. The flag is additive
  (`DebugFlags::checks_enabled()`), so the public `DebugFlags` shape is
  unchanged. This is observability, not a semantic fix: choosing one evaluator
  has to preserve the legacy `unless_range_check` interval logic, which the
  policy requirement does not reproduce.

## [0.8.2]

### Added

- `WeakPrimitiveRule::same_identity`, `InsecureConfigRule::same_identity`,
  and `KeySizeRule::same_identity` / `override_with` are the one definition of
  rule identity both install paths use; they are additive and do not change
  the fact wire shape.

### Fixed

- **Fact-authored severity is no longer dropped.** `CheckerFinding.severity`
  was copied from the driving fact (spec rule, learned check, authored policy)
  and then ignored: `advisory_from_checker` re-derived the level from the
  language registry. A learned `severity: critical` stayed at the registry's
  warning, a corpus `severity: info` became warning, and `health`'s `low`
  became warning. Severity now resolves registry < fact < bundle pattern
  through the shared six-label parser; an unparseable non-empty label warns
  and keeps the registry level instead of silently choosing a tier.
- **Weak-hash, insecure-config and key-size messages are live.** The six
  emissions in `checks/weak_hash.rs` wrote `message: String::new()`, so
  `WeakPrimitiveRule.message`, `WeakCryptoFact.message`, `KeySizeRule.message`
  and `InsecureConfigRule.message` were authored but unread. They are now
  carried verbatim: a bundle's prose wins, and the spec default pack leaves the
  field empty so the `frensense-lang` template renders from `params`.
- **A later fact overrides a rule with the same identity instead of
  appending.** `FactTable::apply_with` / `merge` deduped these tables with a
  whole-struct `contains`, so a consumer bundle overriding severity, message,
  or credential context appended a second rule that the first-match loop never
  reached: the documented "consumer bundle overrides the default pack" order
  was false for weak-hash, insecure-config and key-size rules. Identity is now
  the rule's call coverage (`rule_id` + selector/bare calls, `rule_id` +
  prefix, `rule_id` + call + slot), and the key-size floor is monotone
  (`max(existing, new)`) so a later seed can tighten it but never relax it.

## [0.8.1]

### Added

- **`ProgramBuilder`: per-file lowering as a first-class capability.**
  `add_file(path, source, ext, facts)` lowers exactly one file and returns a
  `FileReport` (functions produced, wall time, partial parse, lowering
  error); `finish()` merges the submitted files path-sorted and resolves
  modules. Lowering is local, so a frontend owns the loop, can parallelize
  or stop early, and gets progress from the call it made — no callback and
  no engine-owned UI state. This is the seam `scan` and
  `prepare_with_facts` are now built on.
- **`scan_file`: the single-file scan capability.** One file in, findings
  whose source and sink both live in that file out. `scan` /
  `scan_prepared` remain the interprocedural capability; the distinction is
  scope, not a second algorithm.

### Changed

- **The scan API is analysis-only again.** `ScanProgress`,
  `ScanProgressCallback`, `scan_with_progress`,
  `prepare_with_facts_with_progress`, `scan_prepared_with_progress` and
  `debug_flags::peak_rss_kb` are gone. They were added after the published
  `0.8.0` to let the CLI render a progress bar, which put terminal and
  process-metric concerns inside the engine crate; the consumer now drives
  `ProgramBuilder` and reads its own RSS. Relative to the published `0.8.0`,
  `0.8.1` is purely additive (the builder and `scan_file`), so dependents
  keep their `^0.8.0` requirement and no sibling manifest moves.
- **Every public item of `frensense-engine` is now documented, and the crate
  enforces it.** `cargo check` with `-W missing_docs` reported 507 undocumented
  public items (IR instructions and terminators, fact and entry kinds, the
  `uaf` check types, SVFG node kinds, taint path steps, lowering visitors,
  scan result types); it now reports 0. `#![warn(missing_docs)]` is set in
  `lib.rs`, so the existing `clippy -D warnings` gate rejects new
  undocumented public items. The `FRENSdbg_STATIC` and `FRENSdbg_PTS` lines in
  the `debug_flags` module docs, which had been merged onto one line, are
  separate again. Where a documented function can panic, a `# Panics` section
  says so (clippy's `missing_panics_doc` fires only on documented items).
  Doc examples run as doctests and assert the behaviour the text claims
  (sink matching and package scoping, `scan` and `scan_file`, SSA phis and the
  budget fallback, dominance, UAF, leak, weak key size, integer overflow,
  policy guards, scan completeness). Corrected docs that did not match the
  code: `ScanResult::findings`, `SSABuilder::work_used`, `InputAccounting::unsupported`,
  `wrap_threshold`. Documentation only: no behaviour or public API change. Measured:
  `RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links"
  cargo doc -p frensense-engine --all-features --no-deps` is clean and
  `cargo test -p frensense-engine --all-features` passes (526 passed, 27 ignored); `cargo test -p frensense-engine --all-features --doc` passes.

## [0.8.0]

### Breaking

- **`SinkFinding` and `BackwardStats` are now `#[non_exhaustive]`**, and
  `SinkFinding` gains a `cut_reasons` field (surfaced by `--explain`). Adding a
  field to these previously all-public constructible types is a breaking change
  under Cargo's `0.x` rules; the `0.8.0` line absorbs it and `non_exhaustive`
  keeps future field additions minor-compatible.
- **`FactTable::sink_signature_scoped` and `FactTable::is_sink_call_scoped`
  take an extra language parameter**, and the types they key on
  (`HintKind`, `LearnedFactEntry`, `TeachableNodeRole`, `PolicyRequirement`)
  gained variants. `cargo semver-checks check-release --release-type patch`
  against the published `0.7.0` reports 6 major checks failing: those arity
  changes, the two `non_exhaustive` structs, and the added enum variants.

### Added

- **The harness understands single-file containers: source passing through
  `lower_source_detailed` is now rewritten by the spec's new `preprocess`
  stage before parsing.** The default is the identity, so nothing changes
  for the six existing languages; the new Vue spec uses it to blank
  template/style markup into same-length whitespace, which keeps every byte
  offset — and every sink span and reported line/column — anchored to the
  original `.vue` file. There is exactly one call site, on the shared
  harness path the scanner, MCP, LSP and the bundler's fact extractor all
  lower through.

- **`--explain` support**: surfaces *where the engine stayed silent*. Every
  explored sink argument that did not become an advisory records the reason the
  backward taint walk was cut (`guard`, `value-const`, `sanitizer`,
  `unresolvable`), so a false negative is no longer a black box.
- **Advisory CWE classification**: findings carry their canonical CWE through
  the reporting pipeline.
- **Language-scoped provider facts**: `FunctionIR` carries the language it was
  lowered from, and sink signatures / source vocabulary are keyed by
  `(language, call)` (`FactTable::lang_sink_signatures` / `lang_sources`), so a
  mixed-language scan no longer arms every file with every language's provider
  vocabulary (measured: 78 -> 26 advisories on a mixed TS/Rust/Python/Go repo,
  0 flows lost per language). The shared table keeps only genuinely
  language-agnostic knowledge.
- **Flow steps carry real locations**: the taint origin records its source
  span (declaration fallback for entry parameters), so SARIF's first
  `codeFlow` step is a region instead of `location: null`, and the origin is
  no longer printed twice.
- **`DiagnosticSink` trait on `CheckContext`**: the check context provides a
  diagnostic interface for truncations and skips. The current default driver
  supplies a no-op sink, so this is an extension seam, not yet an emitted
  telemetry source.
- **`catch_unwind` check isolation**: every non-dataflow check (both
  program-scoped and function-scoped) now runs inside
  `std::panic::catch_unwind(AssertUnwindSafe(...))`. A panicking check records
  `CheckOutcome::Panicked(msg)` in telemetry and prints to stderr; all sibling
  checks continue running. This prevents a single malformed function from
  aborting the entire scan.
- **`check_all_with_registry_and_telemetry`**: a new public entry point accepts
  an explicit `CheckRegistry`, enabling unit tests and future plugin scenarios
  to supply a synthetic check set without touching the global registry.
- **32 MiB worker thread stacks**: each language group scan runs on a
  dedicated OS thread spawned with `stack_size(32 * 1024 * 1024)`. File
  lowering also uses a scoped 32 MiB worker per file, containing unwindable
  panics to the affected file. This reduces stack exhaustion on deeply nested
  inputs; Rust stack overflow aborts are not recoverable by `catch_unwind` and
  still cannot be promised to complete normally.
- **`ScanTelemetry.checks`**: per-check telemetry (`id`, `scope`, `ran`,
  `findings`, `millis`, `outcome`) is collected for every registered check and
  exposed in the JSON `analysis` envelope under `analysis.checks`.
- **`ScanStatus` enum** (`Complete | Partial | Failed`): computed from
  `ScanTelemetry` and the `IncompleteFunction` list after every scan. Drives the
  terminal footer and the `--fail-on-incomplete` exit code.
- **`function_complexity` check** (CWE-1121): cyclomatic complexity ceiling per
  function, ceiling configurable through the CLI's `--max-complexity` and
  enabled by `--hygiene`.
- **`FRENSdbg_MEM`: memory attribution from inside the process.** A debug flag
  (off by default, installed like the other `FRENSdbg_*` flags) dumps RSS plus
  graph sizes at every phase boundary - lowering → SVFG → callgraph → bindings
  → summaries → cross edges → checks → taint - and then per-function and
  per-sink-site deltas inside the backward walk, with visited-state,
  reached-function, context and interned-chain counts per walk. `perf`,
  `valgrind` and `gdb` attachment are all unavailable in a restricted-ptrace
  environment, so the scanner now reports its own allocation behaviour; this is
  how the path-reconstruction clone below was found.
- **Fact-vocabulary fingerprint**
  (`FACT_VOCABULARY_FINGERPRINT`, currently `0x4994_27a8_ed94_e470`): a
  reproducible FNV-1a over the ordered serialized vocabulary (hint kinds +
  `LearnedFactEntry` variants). New fact variants are compile-enforced
  (`HintKind::index` / `LearnedFactEntry::wire_index` exhaustive matches), and a
  ratchet test fails until `FACT_VOCABULARY_FINGERPRINT` is updated - which is
  the cue to bump `BUNDLE_VERSION` and regenerate the default pack.

### Changed

- **Fact-table language keys come from `LanguageSpec::fact_language`**
  instead of `spec.name()`. For the six registered languages this is the
  same string (the default), so existing `.ts`/`.py`/`.c`… scans are
  byte-for-byte unchanged; for the new Vue container spec the key is
  `typescript`, which is what makes the default pack's typescript section
  and consumer-bundle facts apply to `.vue` script bodies — before this,
  a `vue` key excluded a `.vue` file from every language-scoped fact table
  (the pack's `eval`, `req.body` and `innerHTML` furniture was silent on
  SFC code). Four call sites moved to the new key: the per-IR `language`
  stamp in both lowering entry points (which drives every scoped fact
  lookup in the backward and forward engines), the route-pattern lookup,
  and `languages_for_exts`, whose seeding-wide debug assertion now checks
  distinct fact languages rather than a 1:1 spec-to-language map.
- **Module-resolution candidate extensions include the container formats
  they resolve**: `import ... from './Comp.vue'` now resolves alongside
  the TS/JS candidates, and the previously missing `.mts`/`.cts` are
  candidates too.

### Fixed

- **Guard denylist matching strips literal quotes before testing patterns.**
  `FactTable::is_guard_denylist` tested raw literal text (`"\"\""`, `"'admin'"`)
  against patterns. When the quote delimiters (`'`, `"`) were added to the
  guard denylist, any quoted literal matched against its own enclosing quotes,
  inverting comparisons like `if v != ""` into false guards that marked the true
  branch sanitized. Unquoting the literal before testing against denylist
  patterns preserves normal string comparisons while recognizing break-out
  delimiter rejections (`if "'" in bar: return`).
- **Module-scope statements are analyzed.** Dataflow and policy checks only
  ever ran over `FunctionIR`s extracted from function bodies, so the same two
  statements were one finding inside `def handler():` and silent at file
  scope: `cmd = request.args.get('c'); os.system("echo " + cmd)` produced **0**
  findings at the top level, under a top-level `if True:`, and as a bare JS
  `execSync('ls ' + process.argv[2])` expression. That left CLI tools,
  ETL/notebook scripts, Django `settings.py`, and
  `if __name__ == "__main__": app.run(debug=True)` outside every analysis
  except the static pseudo-IRs that only carry declaration initializers. The
  harness now lowers the file's root-level executable statements into one
  `<module>` pseudo-function (`is_static_data`, so it is never a call target).
  Functions (their own IRs), imports, and JS/TS `const`/`let`/`var`
  statements - already owned by the binding walk or a static pseudo-IR - are
  skipped, so nothing is lowered twice; a file with no module-level
  instruction gains no pseudo-function. Measured on OWASP BenchmarkPython:
  unchanged at TP **172** / FP **40** / FN **280** / TN **738**, score
  **32.9%** (the corpus is function-only), while the four shapes above went
  from 0 to 1 finding each, and the function/declaration controls still report
  exactly once. Known limit: a module-level binding that feeds a later
  module-level sink (`const input = process.argv[2]; execSync(input)`) spans
  two IRs, so the source is not linked to that sink; the sink is found, the
  flow is not.
- **A branch or `match` arm whose condition is fixed at compile time is no
  longer lowered.** Every arm used to be lowered and merged, so an assignment
  in an arm that can never execute reached the join and the backward walk
  reported taint no execution can produce. A table lookup that selects a fixed
  label is the everyday shape: `possible = "ABC"; guess = possible[1]; match
  guess: case 'A': bar = param; case 'B': bar = 'bob'; ...`, where the dead
  `case 'A'` / `case 'C' | 'D'` assignments tainted `bar` although `guess` is
  `'B'`. A small evaluator (`ir/lowering/const_eval.rs`) now answers for
  literals, variables bound to a literal (or another decidable value) earlier
  in the same straight-line region, and the operators whose result on those
  values is unambiguous (arithmetic, comparison, `in`/`not in`, `is`,
  `and`/`or`). `visit_branch` lowers only the taken arm, and `visit_match`
  lowers only the selected Python arm - literal, union, and `_` patterns, no
  guards; an arm whose pattern is a capture/class/dict/constant reference, or
  any construct the evaluator cannot decide, keeps the old over-approximate
  lowering. Constants are invalidated at every join (`if`, loop, `switch`,
  `match`, ternary, preprocessor chain, `try`), so a variable assigned on one
  path is never treated as constant after the merge. Measured on OWASP
  BenchmarkPython: score **31.0% -> 32.9%** (FP **55 -> 40**, TP unchanged at
  **172**); the 15 fixed cases are lookups broken by an unreachable tainted
  arm. The remaining lookup-shaped alerts have an arm that really is taken
  (`guess = possible[0]`) or come from guard/sink semantics, not folding.
  The classification half (Python `match_statement` reaching `visit_match` at
  all) is in `frensense-lang`.
- **A handler parameter is a source when the language spec classifies it, and
  Python's annotated parameters are bound again.** Two gaps kept framework
  handlers silent. `bind_params` had no arm for Python's `typed_parameter`
  (its binding is the node's first child, not a `name` field) or for the
  defaulted/splat wrappers, so `def h(x: Request)` never recorded `x` as a
  parameter at all and the body reference was lowered as an undeclared name.
  Separately, the hook that answers "is this parameter attacker input?"
  (`LanguageSpec::classify_param_taint`, implemented by every provider) had no
  caller in the engine - only the pack's name/type vocabulary seeded a
  parameter. `SourceScope::classifies_param` now consults the hook with the
  parameter's name and annotation, so FastAPI's `Request` type - which no pack
  source pattern enumerates - starts the flow:
  `def run(x: Request): os.system("echo " + x.query_params.get("c"))` goes from
  **0 findings to 1** with the binding renamed, matching the `request`-named
  shape that already fired. Only `UserInput` origins seed backward taint (the
  environment/filesystem/network categories are not yet distinguished by the
  analysis, and honouring them would turn every parameter named `config` or
  `env` into a source), and entry-only names stay withheld, so the classifier
  cannot re-widen `argv` outside `main`. Scalar handler parameters
  (`def run(cmd: str)`) remain non-sources: whether a scalar carries request
  data depends on route registration, which the spec hook cannot see. Wiring
  the hook also activates the sibling `frensense-lang` fix that keeps the
  borrow marker in the Rust classifier (`&Path` is a filesystem path, not the
  axum `Path` extractor).
- **The points-to fixed point terminates on real code.** `SvfgBuilder` ran
  `while changed { … }` inside `PointsToAnalysis::analyze_inner` with no
  iteration cap, and on real repositories it never converged: a temporary pass
  counter printed `passes=200000 pts=315 fields=4` - the iteration count kept
  doubling while both set sizes stayed frozen, so nothing was being added any
  more. The only non-monotone rule in the loop was the **strong update**: a
  non-variable `StoreField`/`StoreElement` did `set.clear(); changed = true;`
  while other instructions merged the same `(loc, field)` back in - a
  clear-then-merge cycle that can never reach "no change". Field writes are now
  weak (union-only, monotone) for a may-analysis, and the loop carries a hard
  pass budget (`MAX_PASSES`) with a conservative fallback: on expiry the
  analysis stops refining and reports non-convergence instead of looping.
  `PointsToAnalysis::converged()` exposes the outcome to callers and
  `FRENSdbg_PTS=1` prints per-pass `{pass, killed, pts, fields}` traces. The
  three files that hung forever (`libpng/contrib/libtests/pngstest.c`,
  `nextjs/packages/next/src/shared/lib/dynamic.tsx`, `redis/src/server.c`) now
  converge in ≤ 5 passes, and libpng scans end-to-end in **17.6 s / 63
  findings** where it previously never returned.
- **SSA dominance was cubic; it is linear now.** The sequential-if-chain blowup
  (`repros/n10_perf/gen.py N`: N=100 → 0.13 s, N=400 → 6.8 s, N=3000 never
  finished) was not in taint analysis at all: phase taps showed
  `SSABuilder::build()` alone going 184 ms → 1507 ms → 12 044 ms, 8× per
  doubling, while parse+walk stayed in milliseconds. Two defects in
  `frensense-engine/src/ir/ssa.rs`: `compute_immediate_dominators` recomputed
  full dominator *sets* with a naive fixpoint iterated in random hash order
  (O(B³)), and the idom search then rescanned its candidates linearly (O(B²)
  per pass). Rewritten with the Cooper–Harvey–Kennedy iterative algorithm
  (reverse post-order, intersect on the dominator tree): **12 044 ms → 3.4 ms
  at N=400**, and `gen.py 3000` completes in 35.9 s / exit 0.
- **A per-function work budget reports degraded analysis instead of hanging or
  silently weakening it.** SSA construction is bounded by
  `DEFAULT_SSA_BUDGET` (5 000 000 units). On expiry the function falls back to
  its raw flow-insensitive IR, its phi placement is undone, and
  `FunctionIR::analysis_incomplete` is set. That is surfaced end-to-end rather
  than swallowed: the `--json` report gains an `analysis_incomplete` array
  naming each degraded function and its file, and the CLI warns about them on
  stderr. No function is ever dropped or silently scanned with a weaker
  result.
- **Taint-path reconstruction no longer clones a whole `FunctionIR` per
  step - this is what made real C repositories run out of memory.**
  `reconstruct_path` pushed `self.prog.functions[cf].ir.clone()` into the chain
  for every hop, so one deep walk across the program graph retained a full
  function IR (blocks, var metadata, string tables) per path step. On
  `redis/src` a single `fopen` walk from `cliLoadPreferences` allocated
  **1.47 GiB** in that reconstruction, and the whole-directory scan aborted at
  5.65 GiB after 215 s - every individual file in the same tree scanned in
  ≤ 4 s and ≤ 50 MB, so only the multi-file path was affected. The chain now
  borrows the IR and reads only the byte span it needs, which takes that same
  site from 1.47 GiB to 22 MB. Measured after the fix: the 96-file subset that
  aborted at 5.1 GiB / 182 s now runs in **42 s / 845 MB**, `redis/src` (229
  files) in **126 s / 2.68 GB**, and the whole `redis` checkout in **350 s /
  2.64 GB with 64 advisories** - all exit 0.
- **The install-time language merge no longer shares one name space.** Removing
  foreign *entries* from the vocabulary tables was not enough, because the
  install merged every language's vocabulary into one name-keyed table
  (`apply_language_entries` built a per-language temp table and then merged it
  last-wins). Any scan that contained two languages shared one name space:
  adding a single `.rs` file to a TypeScript package took the scan from 6
  findings to 40, every one of them a `prisma.order.create(...)` /
  `catalog.output(...)` / `logger.log(...)` call in `.ts` files armed by Rust's
  `File::create`, `Command::output` and `log` macros. The mirror error existed
  on the source side: Go's `http.ResponseWriter` parameter name `w` seeded
  taint in TypeScript files, and TypeScript's `input` did the same in Rust.
  Sink signatures (`lang_sink_signatures`) and source vocabulary
  (`lang_sources`) are now keyed by `(language, call)` / `language`,
  `FunctionIR` carries the language it was lowered from, and every match site
  (backward walk, forward engine, sink-alert predicates) passes its own
  language; the shared table keeps only genuinely language-agnostic knowledge
  (`"*"` pack group, bundle facts, hand-built configs). A blanket all-args
  placeholder seeded from `TaintConfig::sinks` never shadows the language's own
  slot/identity knowledge. Measured on a mixed TS/Rust/Python/Go repo: 78 -> 26
  advisories (52 removed, 0 added); each language still reports its own flows.
  Two probes that had been passing through the leak were corrected: `probe_57`
  (return-object-field) used a local named `w` and is now an explicit
  `Blind spot:` (a callee-allocated container's field has no cross-function
  heap edge), and the two-phase heap test now hands the engine its fact table.
- **Provider facts are language-scoped** (see above): `FunctionIR::language`,
  `FactTable::lang_sink_signatures` / `lang_sources`, and language-aware
  `is_sink_call_scoped` / `sink_signature_for_language` / `SourceScope`. The
  scoping rule is the second half of the merge-safety rule (all-args never
  widens slot-restricted): a fact that knows a call's slots beats a blanket
  name-only placeholder, whatever lane it sits in.
- **Bare last segments stopped arming unrelated receivers**: a sink
  declared under a module (`pickle.loads`, `subprocess.run`, `yaml.load`)
  publishes a bare shadow of its last segment because the walker matches a
  virtual call by method name, and that shadow used to arm every receiver in
  the program - `json.loads` inherited unsafe deserialization, `f.read(n)`
  inherited path traversal, `Workflow.run` inherited command injection. The
  fact table now records which roots a qualified declaration named
  (`receiver_qualified_sinks`) and which names a language declares bare
  (`bare_sink_names`); a name that is only ever declared qualified arms only
  under its own root or import origin, and a name a language never declares
  bare is verb-gated as well. Measured on four real repositories: 111 -> 93
  findings, every removed finding reviewed as a false positive, OWASP
  BenchmarkPython score unchanged (TPR 38.1%, FPR 7.1%), and the Juice Shop
  scan 3x faster (167s -> 54s) because the call graph no longer fabricates
  same-named interprocedural edges.
- **Minified JavaScript is skipped by content**: a single-line bundle with no
  filename hint was lowered as ordinary source, producing findings no one
  can act on.
- **The last two name-based guesses in the engine are pack facts**: the
  engine no longer assumes a call named `prepare*` creates a bound-parameter
  statement handle, or that a literal `false` argument disclaims security use
  of a weak digest. `HintKind::PreparedStatementPrefix` and
  `HintKind::WeakHashDisclaimer` carry those vocabularies in the default pack
  (and in any bundle that teaches them), so a new driver's factory spelling
  or a codebase's own disclaimer token is taught rather than compiled in. An
  empty set recognises nothing, so a config that teaches nothing never
  suppresses a flow. Behaviour is unchanged on the measured corpora (OWASP
  BenchmarkPython: TPR 38.1% / FPR 7.1%; 92 real-repo findings either side
  of the refactor).
- **Branch-arm-assigned variables survive the merge**: variables assigned only
  inside a `match`/`switch` arm were dropped from the environment at the branch
  merge (`env.pop` without hoisting), so a value defined in one arm and consumed
  after the branch lost its taint. The lowering now hoists per-arm bindings
  through a `hoist_arm_scope` pass, restoring flows that cross an arm boundary.
  CWE-22 class TPR 33.8% -> 35.4%, CWE-78 class TPR 23.1% -> 30.8%.
- **Propagator install is consistently last-wins**: duplicate `join`/`Join`
  propagator entries (a string/array method and a path-builder sharing one bare
  call key) resolved by order-dependent accident. The install used first-wins
  for the last-segment alias and an append-only receiver-block set, so a
  `tainted_receiver: false` entry permanently blocked the receiver edge even
  when a later `true` entry should unblock it - silently dropping the
  string/array-`join` receiver->return flow (Python `sep.join(...)`, JS
  `[...].join(...)`). `propagator_blocks_receiver` is now a two-way map
  (`call -> blocked`), and both the arg slots and the receiver flag install
  last-wins; `merge` matches. The redundant path-join duplicates (Python, Go,
  JS) and a duplicate JS `toString` are removed, with a packgen regression test
  asserting no duplicate propagator keys per language. OWASP score unchanged
  (25.9%).
- **Borrowed parameter types no longer match framework extractors**: the
  type-named source matcher strips the `&` when normalizing a parameter type,
  so `fn load(root: &Path)` no longer matched axum's `Path` extractor and
  reported every file-reading helper as attacker-controlled. The borrow marker
  is kept (`&Path` is `std::path::Path`); by-value extractors (`Path<T>`) still
  fire. New fixtures: `type_source_tests`.

#### C Taint Precision

- **C command-line false positives reduced**: name-only `argv`/`argc` references
  no longer count as attacker-controlled sources, and path-labeled sinks only
  inspect path-carrying arguments, not mode flags, lengths or other slots.
- **BFS parent is now stable across multi-edge nodes**: the backward taint walk
  kept the *last* BFS parent seen for each node rather than the first. On graphs
  where multiple edges reach the same taint node the reported path could diverge
  from the actual flow depending on iteration order. `record_parent` now writes
  only when no entry exists, making the reconstructed path deterministic and
  correct for the first-discovered route.
- **Name-only `argv`/`argc` references are not sources**: the C source matcher
  previously treated any identifier named `argv` or `argc` as attacker-controlled
  input regardless of context. Name-only uses (e.g. passing `argc` as an integer
  count) are now silent; only call-position uses of `argv` that carry a path
  argument continue to taint. Eliminates a class of false positives on C command
  dispatch code.
- **Non-path sink arguments in C are silent**: path-labeled C sinks
  (`fopen`, `open`, `stat`, etc.) previously armed every argument slot. The
  forward predicate now restricts taint alerting to slots that actually carry a
  path value, leaving integer flags, mode bits, and buffer-length arguments
  clean.
- **C destination-buffer writes preserve taint**: calls described by the
  default pack's buffer vocabulary now connect a source argument to later
  reads of an aliased destination buffer. This closes the missed
  `strcpy(buf, argv[1]); system(buf)` flow without treating every call argument
  as a write or adding analysis work to non-C functions.
- **C buffer vocabulary covers appends, copies and formatted writes**: the
  default pack's buffer contract named only `strcpy`, a source-less `strncpy`
  and a source-less `snprintf`, so `strcat(buf, argv[1]); system(buf)` stayed
  silent while the same `strcpy` flow alerted. The vocabulary now carries
  `stpcpy`, `strlcpy`, `strcat`, `strncat`, `strlcat`, `sprintf` and `snprintf`
  with source arguments (`strncat`/`strlcpy`/`strlcat` sourced from argument 1,
  bounded by argument 2; `sprintf`/`snprintf` sourced from the first variadic
  argument, the one the format consumes), so an appending or formatted write
  connects `strcat(dst, argv[1])` to a later `system(dst)`. Separately, a
  destination reached through pointer arithmetic lost its identity:
  `strcpy(dst + 3, src)`, `&dst[i]` and `(char *)dst` lower to a temporary, so
  the write was modelled against that temporary instead of the buffer, and no
  later read of `dst` was tainted. The SVFG now strips `+`, `-`, casts and address-of back to
  the variable naming the object, stopping at the first definition that is not
  one of those, so a pointer loaded from memory is never mistaken for the
  object it points at. The vocabulary half of this change is in
  `frensense-packgen`; three new `path_tests` fixtures (append, formatted write,
  offset destination) report `system(dst)` Clean before the change and
  Vulnerable after, and `cargo test --workspace --all-features` stays green
  (504 engine tests).
