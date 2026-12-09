// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Bootstrap policy-cluster and memory-vocabulary data (Phase 6.1).
//!
//! The tables `frensense-lang` used to ship as `policy.rs` /
//! `memory.rs` bootstrap statics, moved here because the default pack is
//! now their only home: the generator reads them to emit
//! [`LearnedFactEntry`](frensense_engine::analysis::taint::facts::LearnedFactEntry)s,
//! the committed `.frc` asset carries them, and the spec-side `known_*`
//! seeds are gone from lang. Consumed only by [`super::default_pack`];
//! nothing in lang, the engine or the bundler references these names anymore.

use frensense_engine::analysis::taint::facts::{
    AllocCapacity, BufferBuiltinSpec, InsecureConfigRule, IntegerOverflowRule, KeySizeRule,
    MemoryFuncSpec, WeakPrimitiveRule,
};

/// Containment-test callees (last segment): `includes` is the canonical JS
/// shape; `indexOf`/`contains` count when the result feeds a boolean guard.
pub(crate) static BOOTSTRAP_CONTAINMENT_CALLEES: &[&str] = &["includes", "indexOf", "contains"];

/// Credential-setting call names (last segment): functions whose argument
/// is a plaintext password by convention.
///
/// Not listed: `hashpw` (bcrypt's own KDF entry point) and the
/// `set_password` / `setPassword` setters (they delegate to the framework's
/// hasher; the policy question belongs to the hasher, not the setter).
pub(crate) static BOOTSTRAP_CREDENTIAL_SINKS: &[&str] =
    &["hash", "hashPassword", "setSecret", "set_secret"];

/// Receiver-name fragments of password-hashing libraries: a credential
/// passed to `bcrypt.hash`, `argon2.hash`, `password_hash.hash` (pwdlib),
/// `pwd_context.hash` (passlib) is the intended KDF use.
/// Lowercase name prefixes of calls that create a bound-parameter statement
/// handle: the handle then executes text fixed at creation, so the arguments
/// of its later calls are bindings, not SQL. Prefix matching covers the
/// driver spellings - `Prepare`, `PrepareContext`, `prepareStatement`,
/// `prepare_cached`, `prepare_typed`, `prepareQuery` - without the engine
/// hardcoding any of them. A corpus bundle can extend the set for a driver
/// the pack does not know.
pub(crate) static BOOTSTRAP_PREPARED_STATEMENT_PREFIXES: &[&str] = &["prepare"];

/// Lowercase argument tokens that disclaim security use of a weak digest:
/// `has_md5(data, false)` marks the digest as a checksum or cache key rather
/// than credential protection, so it is not a weak-hash policy violation.
/// Only trailing positions count (slot 0 is the data being hashed).
pub(crate) static BOOTSTRAP_WEAK_HASH_DISCLAIMERS: &[&str] = &["false"];

pub(crate) static BOOTSTRAP_KDF_RECEIVER_HINTS: &[&str] = &[
    "bcrypt",
    "argon",
    "scrypt",
    "pbkdf",
    "passlib",
    "pwdlib",
    "pwd_context",
    "password_hash",
    "passwordhasher",
    "password_hasher",
];

/// Credential parameter names (source_name of the arg var) that mark a
/// value as a plaintext credential.
pub(crate) static BOOTSTRAP_CREDENTIAL_PARAMS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "clearTextPassword",
    "clearPassword",
    "newPassword",
];

/// Schema number-builder methods (last segment) that produce an unbounded
/// numeric field when their builder chain lacks a `.max()`/`.min()` call.
pub(crate) static BOOTSTRAP_SCHEMA_BUILDERS: &[&str] = &["number", "int", "float", "bigint"];

/// Methods that would actually enforce a bound on the builder chain.
pub(crate) static BOOTSTRAP_SCHEMA_ENFORCERS: &[&str] = &[
    "max",
    "min",
    "minimum",
    "maximum",
    "int",
    "multipleOf",
    "step",
];

/// Bound keywords whose appearance in a description implies a declared
/// (but unenforced) numeric policy.
pub(crate) static BOOTSTRAP_SCHEMA_KEYWORDS: &[&str] =
    &["maximum", "max", "minimum", "min", "limit", "up to"];

/// Substring hints marking a *function parameter* as a URL/redirect target
/// (`url`, `toUrl`, `redirect`, ...).
pub(crate) static BOOTSTRAP_URL_PARAM_HINTS: &[&str] = &["url", "redirect"];

/// Substring hints marking an *argument* as URL-ish in a containment guard.
pub(crate) static BOOTSTRAP_URL_ARG_HINTS: &[&str] = &["url", "redirect", "allowed"];

/// Substring hints marking a string literal as an absolute URL
/// (`http...`, `scheme://...`).
pub(crate) static BOOTSTRAP_URL_LITERAL_HINTS: &[&str] = &["http", "://"];

/// Substring hints marking a function/module name as security-context code
/// (used by the opaque hash-wrapper heuristic).
pub(crate) static BOOTSTRAP_SECURITY_CONTEXT_HINTS: &[&str] = &["insecure", "security"];

/// Substring hints marking a call as an *authentication check* whose result
/// gates an early-return branch (`security.authenticatedUsers.from(req)` →
/// `if (!user) return`). Matched against the dotted call path
/// (`receiver chain + method` or static callee), lowercased substring.
pub(crate) static BOOTSTRAP_AUTH_GUARD_HINTS: &[&str] = &[
    "authenticate",
    "isauthorized",
    "isaccounting",
    "req.user",
    // The same principal in the other ecosystems' spelling: Flask/Django
    // read it off the request or the app context, and the dotted-path match
    // keeps `request.user.id` and `g.user.id` in one vocabulary.
    "request.user",
    "g.user",
    "currentuser",
    "current_user",
    "loggedinuser",
    "requireauth",
    "checkauth",
    "ensureloggedin",
    "session.user",
];

/// Substring hints marking a callee whose *algorithm choice* is security-
/// sensitive (`jwt.verify(t, s, 'none')`, `jwtSign(p, s, alg)`): the
/// `insecure_jwt_algorithm` rule fires only on these operations - harness
/// wrappers that merely embed the literal (`jwtChallenge(...)`) are not
/// algorithm decisions. Matched against the full call path.
pub(crate) static BOOTSTRAP_JWT_ALGORITHM_HINTS: &[&str] =
    &["verify", "decode", "validate", "check", "parse", "sign"];

/// Substring hints marking an *enclosing function or parameter* as
/// credential context: a weak digest there is a password-KDF shape
/// (`hashPassword(clearTextPassword)`), while the same primitive in a
/// generic utility (`const digest = (data) => ...`) is not.
pub(crate) static BOOTSTRAP_CREDENTIAL_CONTEXT_HINTS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "credential",
    "token",
    "login",
    "signin",
    "passphrase",
    "privatekey",
    "kdf",
    "apikey",
];

// The weak-hash, insecure-config and key-size rules deliberately carry no
// `message`: the observation body for a spec rule renders from the
// `frensense-lang` template keyed by rule id and params. A copy here would be a
// second, unreachable source of the same prose; only bundle-authored rules
// carry their own message (`LearnedFactEntry`). The allocation-overflow rule
// below is the exception: its `message` is a template *param*, not the
// observation body, so it is a live input rather than dead prose.
/// The bootstrap weak-hash policy table: universal crypto policy facts
/// (Node `createHash`, Python `hashlib.new`, bare `md5`/`sha1`).
pub(crate) static BOOTSTRAP_WEAK_HASH_RULES: std::sync::LazyLock<Vec<WeakPrimitiveRule>> =
    std::sync::LazyLock::new(|| {
        vec![
            // Node crypto: createHash('md5'), createHash('sha1')
            WeakPrimitiveRule {
                rule_id: "weak_hash".to_string(),
                selector_calls: ["createHash"].iter().map(|s| s.to_string()).collect(),
                bare_calls: ["md5", "sha1"].iter().map(|s| s.to_string()).collect(),
                selector_slot: 0,
                weak_selectors: ["md5", "md4", "sha1", "sha"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                requires_credential_context: true,
                severity: "warning".to_string(),
                message: String::new(),
            },
            // Python hashlib / passlib: hashlib.new('md5', ...)
            WeakPrimitiveRule {
                rule_id: "weak_hash".to_string(),
                selector_calls: ["new"].iter().map(|s| s.to_string()).collect(),
                bare_calls: ["md5", "sha1"].iter().map(|s| s.to_string()).collect(),
                selector_slot: 0,
                weak_selectors: ["md5", "md4", "sha1", "sha"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                requires_credential_context: false,
                severity: "warning".to_string(),
                message: String::new(),
            },
        ]
    });

/// The bootstrap allocation-size overflow rules (LP64 `SIZE_MAX` threshold).
pub(crate) static BOOTSTRAP_INTEGER_OVERFLOW_RULES: std::sync::LazyLock<Vec<IntegerOverflowRule>> =
    std::sync::LazyLock::new(|| {
        vec![IntegerOverflowRule {
            rule_id: frensense_lang::rules::INTEGER_OVERFLOW_ALLOC.to_string(),
            wrap_threshold: 18_446_744_073_709_551_615,
            severity: "critical".to_string(),
            message: "Integer overflow in allocation size (CWE-190/CWE-680): \
                      the size multiplication can wrap past SIZE_MAX, so the \
                      allocation is undersized and the count-driven fill \
                      overflows the heap buffer"
                .to_string(),
            // The bootstrap rule keeps the zero-FP provable-range contract;
            // an unbounded-operand modality must be taught by a corpus.
            unbounded_product: false,
        }]
    });

/// The bootstrap insecure-config table.
pub(crate) static BOOTSTRAP_INSECURE_CONFIG_SELECTORS: std::sync::LazyLock<
    Vec<InsecureConfigRule>,
> = std::sync::LazyLock::new(|| {
    vec![
        // jwt.sign(payload, secret, { algorithm: 'none' }) style appears as a
        // string selector on some APIs; `none`/`HS1` in the `alg` slot.
        InsecureConfigRule {
            prefix: "jwt".to_string(),
            selectors: ["none", "hs1"].iter().map(|s| s.to_string()).collect(),
            rule_id: "insecure_jwt_algorithm".to_string(),
            severity: "warning".to_string(),
            message: String::new(),
        },
    ]
});

/// The bootstrap key-size policy table.
pub(crate) static BOOTSTRAP_KEY_SIZE_RULES: std::sync::LazyLock<Vec<KeySizeRule>> =
    std::sync::LazyLock::new(|| {
        vec![
            KeySizeRule {
                rule_id: "weak_rsa_key_size".to_string(),
                call: "generateKeyPair".to_string(),
                slot: 0,
                min_bits: 2048,
                kind: "RSA".to_string(),
                severity: "warning".to_string(),
                message: String::new(),
            },
            KeySizeRule {
                rule_id: "weak_rsa_key_size".to_string(),
                call: "generateKey".to_string(),
                slot: 0,
                min_bits: 128,
                kind: "symmetric keys".to_string(),
                severity: "warning".to_string(),
                message: String::new(),
            },
        ]
    });

/// Known *wrapper* names whose entire purpose is hashing: a weak selector
/// inside the wrapper (checked cross-function by the corpus replay gate) or
/// a suspicious receiver qualification makes these worth flagging. Bare
/// wrappers like `security.hash(...)` are the Juice Shop weakPassword
/// shape: the wrapper resolves to `createHash('md5')` elsewhere in the
/// same file.
pub(crate) static BOOTSTRAP_SUSPICIOUS_HASH_WRAPPERS: &[&str] =
    &["hash", "hashpw", "hashPassword", "digest"];

const fn fresh(name: &'static str, capacity: AllocCapacity) -> MemoryFuncSpec {
    MemoryFuncSpec {
        name,
        returns_fresh: true,
        capacity,
        consumes_params: &[],
    }
}

const fn fresh_consuming(
    name: &'static str,
    capacity: AllocCapacity,
    consumes_params: &'static [usize],
) -> MemoryFuncSpec {
    MemoryFuncSpec {
        name,
        returns_fresh: true,
        capacity,
        consumes_params,
    }
}

const fn dealloc(name: &'static str) -> MemoryFuncSpec {
    MemoryFuncSpec {
        name,
        returns_fresh: false,
        capacity: AllocCapacity::Unknown,
        consumes_params: &[0],
    }
}

/// The bootstrap memory vocabulary: the C family plus the common bindings
/// (GLib, kernel, sqlite, OpenSSL, Apache, libxml, cJSON) that server
/// code links against. This is the default for every spec - providers
/// whose language has a different memory model (Go GC, JVM, JS) may
/// override with a narrower table.
pub(crate) static BOOTSTRAP_MEMORY_FUNCS: &[MemoryFuncSpec] = &[
    // Deallocators: consume parameter 0, return nothing fresh.
    dealloc("free"),
    dealloc("g_free"),
    dealloc("kfree"),
    dealloc("cJSON_Delete"),
    dealloc("apr_palloc"), // pool-allocated, ownership passes to the pool
    dealloc("CRYPTO_free"),
    dealloc("xmlFree"),
    dealloc("sqlite3_free"),
    // Sized allocators: capacity = argument 0.
    fresh("malloc", AllocCapacity::Param(0)),
    fresh("valloc", AllocCapacity::Param(0)),
    fresh("alloca", AllocCapacity::Param(0)),
    fresh("g_malloc", AllocCapacity::Param(0)),
    fresh("g_malloc0", AllocCapacity::Param(0)),
    fresh("kmalloc", AllocCapacity::Param(0)),
    fresh("kzalloc", AllocCapacity::Param(0)),
    fresh("sqlite3_malloc", AllocCapacity::Param(0)),
    // Count × size allocators.
    fresh("calloc", AllocCapacity::ParamProduct(0, 1)),
    fresh("sqlite3_malloc64", AllocCapacity::ParamProduct(0, 1)),
    fresh("kcalloc", AllocCapacity::ParamProduct(0, 1)),
    // Realloc-style: capacity = argument 1, consumes the old pointer.
    fresh_consuming("realloc", AllocCapacity::Param(1), &[0]),
    fresh_consuming("g_realloc", AllocCapacity::Param(1), &[0]),
    fresh_consuming("sqlite3_realloc", AllocCapacity::Param(1), &[0]),
    // Aligned allocator: capacity = argument 1 (size), arg 0 is alignment.
    fresh("aligned_alloc", AllocCapacity::Param(1)),
    // String duplicators: fresh, capacity unknown.
    fresh("strdup", AllocCapacity::Unknown),
    fresh("strndup", AllocCapacity::Unknown),
    fresh("g_strdup", AllocCapacity::Unknown),
];

/// Is `name` one of the pack's built-in memory contracts?
///
/// Used by the bundler to avoid re-emitting built-in contracts into a
/// `.frc` bundle (they already ship with the pack). Exact-name match.
/// The bootstrap buffer vocabulary: C's copy/fill/read primitives.
///
/// Owned names (Phase 6): bundle-loaded builtins carry corpus text, so the
/// shared spec type may not be `&'static str`.
pub(crate) static BOOTSTRAP_BUFFER_BUILTINS: std::sync::LazyLock<Vec<BufferBuiltinSpec>> =
    std::sync::LazyLock::new(|| {
        fn bi(name: &str, dst: Option<usize>, src: Option<usize>, len: usize) -> BufferBuiltinSpec {
            BufferBuiltinSpec {
                name: name.to_string(),
                dst_arg: dst,
                src_arg: src,
                len_arg: len,
            }
        }
        vec![
            bi("memset", Some(0), None, 2),
            bi("bzero", Some(0), None, 1),
            bi("memcpy", Some(0), Some(1), 2),
            bi("memmove", Some(0), Some(1), 2),
            // `strcpy` has no length argument; `usize::MAX` makes the spatial
            // checker skip length-based bounds while the SVFG still models
            // its destination write for taint propagation.
            bi("strcpy", Some(0), Some(1), usize::MAX),
            bi("strncpy", Some(0), Some(1), 2),
            bi("stpcpy", Some(0), Some(1), usize::MAX),
            bi("strlcpy", Some(0), Some(1), 2),
            // Appending copies: the destination keeps its old bytes and gains
            // the source's, so a later read of it carries the source's taint.
            bi("strcat", Some(0), Some(1), usize::MAX),
            bi("strncat", Some(0), Some(1), 2),
            bi("strlcat", Some(0), Some(1), 2),
            // Formatted writes: `src_arg` is the FIRST variadic argument
            // (the first value the format consumes); later variadic values
            // are not modelled.
            bi("sprintf", Some(0), Some(2), usize::MAX),
            bi("snprintf", Some(0), Some(3), 1),
            bi("fgets", Some(0), None, 1),
            bi("read", Some(1), None, 2),
        ]
    });

// ── Structural vocabularies (Phase 6.5) ────────────────────────────────────────
//
// The seven tables that used to seed from the `LanguageSpec` trait
// defaults (`known_guard_denylist`, `known_stack_allocators`, ...).
// Moved verbatim in Phase 6.5 so the bare spec seed carries no data at
// all: the pack's language-agnostic entries are their only home.

/// Guard-denylist markers: comparing user input against a literal that
/// contains one of these rejects the input (`path.contains("..")` →
/// traversal blocked). A lexical fact of injection handling in every
/// language; bundles may extend it via `GuardDenylistPattern` facts.
///
/// The quote characters are the string-literal break-out markers: an early
/// return on `"'" in value` / `value.includes('"')` is how XPath, SQL, shell
/// and HTML string contexts reject an injection attempt, and the surviving
/// branch has no delimiter left to break out of. Without them the guard is
/// invisible and the value is reported as reaching the sink unchecked.
pub(crate) static BOOTSTRAP_GUARD_DENYLIST: &[&str] = &["..", "'", "\""];

/// Calls whose results live on the current stack frame, not the heap:
/// leak-style checkers must never treat them as leakable allocations
/// (spatial checks still track their capacity like any other buffer).
pub(crate) static BOOTSTRAP_STACK_ALLOCATORS: &[&str] = &["alloca", "_alloca", "__builtin_alloca"];

/// Collection constructors (`Set`, `Map`) whose literal elements the
/// allowlist-definition check reads.
pub(crate) static BOOTSTRAP_COLLECTION_CONSTRUCTORS: &[&str] = &["Set", "Map"];

/// Methods that describe a schema's keys/shape (the schema-policy check
/// reads them as evidence of a declared shape).
pub(crate) static BOOTSTRAP_SCHEMA_DESCRIBE_METHODS: &[&str] = &["describe", "description"];

/// String literals that compare as the language's null pointer (the C
/// lowering renders the `NULL` macro as the literal `"NULL"`).
pub(crate) static BOOTSTRAP_NULL_TOKENS: &[&str] = &["NULL"];

/// Read-accessor method names of trusted session stores
/// (`authenticatedUsers.get(token)`).
pub(crate) static BOOTSTRAP_SESSION_ACCESSORS: &[&str] = &["get"];

/// Formal parameter names that receive the implicit receiver (`self` in
/// Python/Rust, `this` in JavaScript).
pub(crate) static BOOTSTRAP_RECEIVER_PARAMS: &[&str] = &["self", "this"];

/// HTTP-method verbs that are ambiguous as bare last-segment call names:
/// routers (`app.get`), maps (`m.set`), http clients (`got.post`) and
/// caches (`kv.put`) all share them. A dotted sink entry with one of
/// these last segments arms receiver gating at pack-install time - the
/// call only counts as a sink when its receiver root is a declared client
/// root (the entry's first segment). Formerly
/// `LanguageSpec::known_ambiguous_verbs` (a trait default no provider
/// ever overrode), shed into the pack in Phase 6.6.
pub(crate) static BOOTSTRAP_AMBIGUOUS_VERBS: &[&str] = &[
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "head",
    "options",
    "request",
    "set",
    "render",
    // Verb gating (bare-name FP class): a call with one of these last
    // segments only counts as a sink when its receiver root is a declared
    // client root (roots come from the dotted sink entries). Added alongside
    // the dotted entries in vocab/javascript/tables.rs; guarded by the
    // probe suite in frensense-corpus reports/verb_gate_probes.
    //
    // Armed with import-origin resolution: static calls imported from
    // client packages (child_process, pg) resolve to their package root;
    // receiver calls (pipeline.exec, re.exec, trpc.query, phaser.query)
    // outside client roots are safely suppressed.
    "aggregate",
    "exec",
    "query",
    // SQL/NoSQL driver-verb family (Phase F1: receiver-qualified sinks).
    // Bare `connection.execute(sql)` (mysql2), `db.prepare(sql)` and
    // model-query verbs are matched through (root, method) pairs from
    // dotted entries, not by name alone: a bare-name sink any-receiver
    // fired on `RecipeExecutor.execute(recipe)`, Prisma
    // `db.trade.aggregate(..)` / `db.template.delete(..)` and every array
    // map helper in application code - measured 10+ advisories on one
    // local TS repo, all false positives.
    "execute",
    "count",
    "distinct",
    "remove",
    "prepare",
    // Receiver-gated (bare-name FP class, measured on real repos): these
    // are everyday method names (`ws.send`, `response.status()`,
    // `", ".join(..)`, `buf.write`, `Object.extend`). A call counts as a
    // sink only on a receiver root named by a dotted entry
    // (`res.write`, `os.path.join`, `_.merge`, ...).
    // Capitalised forms (Go) and `Do`: `cache.Get(ctx, key)` shares the
    // name with `http.Get(url)`; the dotted `http.Get` entries qualify it.
    "Get",
    "Post",
    "Do",
    "send",
    "write",
    "read",
    "join",
    "status",
    "merge",
    "extend",
    "defaults",
    "mixin",
    "assign",
    "load",
];
