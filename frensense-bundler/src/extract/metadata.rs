// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The `[frensense]` advisory metadata block a corpus family's positive
//! carries: observation, impact, declared guards, declared sanitizers and the
//! identity the file is expected to report.
//!
//! Parsing is separate from family grouping: grouping needs the block (a
//! declaration can name a family's trigger), but nothing here knows about
//! files, variants or language splits.

/// Advisory metadata from a positive's `[frensense]` comment block.
///
/// Human-facing advisory text baked into the `.frc` as a `BundlePattern`;
/// flow knowledge lives in `learned_facts`, never here. All fields are
/// optional: a family without a `[frensense]` block still groups and votes,
/// it just ships no advisory text.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FamilyMetadata {
    pub observation: Option<String>,
    pub impact: Option<String>,
    pub improvement: Option<String>,
    pub cwe: Option<String>,
    pub cvss: Option<f32>,
    pub owasp: Option<String>,
    pub severity: Option<String>,
    /// Declared prover rule id (`check-rule:`): the family teaches this
    /// allocation-size integer-overflow rule; extraction proposes it as an
    /// `IntegerOverflowRule` fact regardless of delta signal (the replay
    /// gate still validates separation).
    pub check_rule: Option<String>,
    /// Declared wrap threshold (`wrap-max:`): products above this value
    /// cannot be an allocation size on the family's target platform
    /// (default u64::MAX == SIZE_MAX on LP64/LLP64).
    pub wrap_max: Option<u128>,
    /// Declared unbounded-operand modality (`unbounded-product: true`): the
    /// taught integer-overflow rule also fires when BOTH operands of the
    /// size multiplication are unboundedly dynamic (`malloc(rows * cols)`
    /// with operator-provided values). Default off: rules keep the
    /// zero-FP provable-range contract unless the author opts in, and the
    /// replay gate still validates that the corpus separates (the
    /// negative clamps the operands with literal-bound guards).
    pub unbounded_product: bool,
    /// Declared framework package provenance (`package: name`).
    pub package: Option<String>,
    /// Declared enforcement guards (`guard: verify_admin_permission` or a
    /// comma-separated synonym set `guard: verify_admin_permission, user.can`).
    /// Declaring them replaces automatic guard synthesis: the learned fact
    /// accepts ANY of them executing before the trigger (RequireCall
    /// `any_of`), so one family can teach equivalent enforcement helpers,
    /// member-qualified predicates, and alternate spellings. Names are
    /// matched by last callee segment (member paths welcome).
    pub guards: Vec<String>,
    /// Explicit policy requirements authored in the metadata block
    /// (`require-arg-key: <slot|any> <key[,key...]>`): the trigger call's
    /// argument at `slot` must trace to an object construction carrying
    /// one of the keys (`updateMany({ where: ... })`). `usize::MAX` slot
    /// means any argument position. Declaration replaces automatic guard
    /// synthesis: authors state the discriminator instead of hoping the
    /// twin diff collides with it (the Date-guard coincidence class).
    pub require_arg_keys: Vec<(usize, String)>,
    /// Declared vulnerability class (`class:`), a `bug_classes.json` id such
    /// as `inj.sql` or `net.ssrf`. This is the class a learned sanitizer is
    /// scoped to: `isURL` in an SSRF family may not clear a command sink.
    pub class: Option<String>,
    /// Declared purpose (`purpose:`): `knowledge`, `precision` or `anchor`.
    pub purpose: Option<String>,
    /// Declared reporting tier for its authored policy (`tier:`): `stable`,
    /// `beta`, `hygiene` or `experimental`. Only certified corpus bundles can
    /// ship a `stable` policy; the loader caps every other trust tier at
    /// `hygiene`. Absent = the consumer's registry default.
    pub tier: Option<String>,
    /// Declared lifecycle for its authored policy (`status:`): `active`,
    /// `deprecated` or `removed`. `deprecated` loads hidden by default and
    /// announces itself when enabled; `removed` is dropped at load.
    pub status: Option<String>,
    /// `policy: authored` marks a family whose Check/Policy facts are
    /// explicitly authored. Policies are never inferred from a family diff:
    /// without this declaration (or an explicit `guard:` / `require-arg-key:`
    /// requirement) the proposal stage emits no policy fact.
    pub policy_authored: bool,
    /// Declared taint sources (`source-call: name[, name...]`).
    ///
    /// Distinct from `source:`, which is the corpus *provenance* line (CVE,
    /// advisory URL, licence) the lint checks - one names where the finding
    /// came from, the other where tainted data enters.
    ///
    /// A framework source the built-in vocabulary does not know: the call's
    /// result is attacker-controlled. The replay gate still proves it (the
    /// positive must start alerting, the negative must stay quiet), so a
    /// declaration is a hypothesis the corpus has to confirm.
    pub sources: Vec<String>,
    /// Declared taint propagators (`propagator: call[:slot[,slot]]`).
    ///
    /// A transform the engine treats as opaque, so taint on an input slot
    /// never reaches the result. Slots are optional: a bare name declares
    /// that the call is not a barrier without naming the channel.
    pub propagators: Vec<(String, Vec<usize>)>,
    /// Declared receiver origin (`origin: package`) for a fact whose receiver
    /// is not import-derived (a helper that returns the client, a singleton
    /// built elsewhere). Only used when the family's imports cannot resolve
    /// the package.
    pub origin: Option<String>,
    /// Explicitly declared sanitizer calls (`sanitizer: name[, name...]`).
    /// An explicit declaration is what the lint can scope-check; automatic
    /// delta sanitizers are linted against their family's `class:` instead.
    pub sanitizers: Vec<String>,
    /// Declared weak-cryptography calls (`weak-call: name[, name...]`).
    ///
    /// A call's *name* is not evidence about the algorithm it uses: a cache
    /// key hashed with `fast_hash(...)` is benign, while the same call may be
    /// a password hash elsewhere. So a weak-crypto fact is only ever taught
    /// from a selector literal or from this declaration, never from a name
    /// substring.
    pub weak_calls: Vec<String>,
    /// Declared validated argument slots (`sanitized-args: 1` or `1,2`).
    /// Empty = the legacy reading, every argument the call receives. The
    /// consumer gets these on `SanitizerFact::sanitizes_args`, which narrows
    /// a guard-style fact to the slots it really inspects.
    pub sanitized_args: Vec<usize>,
    /// Declared identities the positive is expected to report
    /// (`expect: policy_aget_user_by_uuid`). A `policy_<call>` entry names the
    /// policy rule the family teaches, so the call after the prefix is the
    /// trigger the proposal stage builds that rule for - the author states the
    /// identity, the bundler does not have to infer it from the delta.
    pub expect: Vec<String>,
}

impl FamilyMetadata {
    /// The policy trigger a family's declared identity names.
    ///
    /// `expect: policy_aget_user_by_uuid` says the defect is executing that
    /// call without the enforcement its negative demonstrates. Policies are
    /// authored, never inferred, so this is the author's declaration arriving
    /// in the identity form the replay gate checks - the rule name *is* the
    /// call, prefixed.
    pub fn declared_policy_call(&self) -> Option<String> {
        self.expect
            .iter()
            .find_map(|id| id.strip_prefix("policy_"))
            .filter(|call| !call.is_empty())
            .map(str::to_string)
    }

    /// Parse a `[frensense]` block from a variant's first `head_lines`
    /// lines. Comment prefixes follow the language (`#` for Python, `//`
    /// elsewhere), matching the `check-call` convention. The block is a
    /// run of comment lines whose first line opens with `[frensense]`;
    /// `key: value` lines inside it fill the fields. Only positives
    /// should carry the block, but parsing is variant-agnostic.
    pub fn parse(source: &str, ext: &str, head_lines: usize) -> Self {
        let mut meta = Self::default();
        let mut in_block = false;
        let mut previous: Option<usize> = None;
        for (line_no, body) in comment_bodies(source, ext, head_lines) {
            if body == "[frensense]" {
                in_block = true;
                previous = Some(line_no);
                continue;
            }
            if !in_block {
                continue;
            }
            // Code between two advisory lines ends the block; a comment line
            // before it (a `<script>` opener above a Svelte block) does not.
            if previous.is_some_and(|p| line_no != p + 1) {
                break;
            }
            previous = Some(line_no);
            let Some((key, value)) = body.split_once(':') else {
                // Unknown line inside the block (e.g. `check-call:`) -
                // other parsers consume it; skip here.
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            match key.trim().to_ascii_lowercase().as_str() {
                "observation" => meta.observation = Some(value.to_string()),
                "impact" => meta.impact = Some(value.to_string()),
                "improvement" => meta.improvement = Some(value.to_string()),
                "cwe" => meta.cwe = Some(value.to_string()),
                "cvss" => {
                    if let Ok(v) = value.parse::<f32>() {
                        meta.cvss = Some(v);
                    }
                }
                "owasp" => meta.owasp = Some(value.to_string()),
                "severity" => meta.severity = Some(value.to_string()),
                "check-rule" => meta.check_rule = Some(value.to_string()),
                "wrap-max" => {
                    if let Ok(v) = value.parse::<u128>() {
                        meta.wrap_max = Some(v);
                    }
                }
                "unbounded-product" => {
                    meta.unbounded_product = value.eq_ignore_ascii_case("true");
                }
                "package" => meta.package = Some(value.to_string()),
                "class" => meta.class = Some(value.to_string()),
                "purpose" => meta.purpose = Some(value.to_string()),
                "tier" => meta.tier = Some(value.to_ascii_lowercase()),
                "status" => meta.status = Some(value.to_ascii_lowercase()),
                "policy" => {
                    meta.policy_authored = matches!(
                        value.to_ascii_lowercase().as_str(),
                        "authored" | "true" | "yes"
                    );
                }
                "source-call" => {
                    for name in split_csv_keys(value) {
                        if !meta.sources.contains(&name) {
                            meta.sources.push(name);
                        }
                    }
                }
                "propagator" => {
                    for item in split_csv_keys(value) {
                        let (call, slots) = match item.split_once(':') {
                            Some((call, slots)) => (call.to_string(), parse_slots(slots)),
                            None => (item, Vec::new()),
                        };
                        if !call.is_empty() && !meta.propagators.iter().any(|(c, _)| *c == call) {
                            meta.propagators.push((call, slots));
                        }
                    }
                }
                "origin" => meta.origin = Some(value.to_string()),
                "sanitizer" => {
                    for name in split_csv_keys(value) {
                        if !meta.sanitizers.contains(&name) {
                            meta.sanitizers.push(name);
                        }
                    }
                }
                "sanitized-args" => meta.sanitized_args = parse_slots(value),
                "weak-call" => {
                    for name in split_csv_keys(value) {
                        if !meta.weak_calls.contains(&name) {
                            meta.weak_calls.push(name);
                        }
                    }
                }
                "expect" => {
                    for id in split_csv_keys(value) {
                        if !meta.expect.contains(&id) {
                            meta.expect.push(id);
                        }
                    }
                }
                "guard" => {
                    for g in split_csv_keys(value) {
                        if !meta.guards.contains(&g) {
                            meta.guards.push(g);
                        }
                    }
                }
                "require-arg-key" => {
                    let mut parts = value.split_whitespace();
                    match parts.next() {
                        Some("any") => {
                            for key in parts {
                                meta.require_arg_keys.push((usize::MAX, key.to_string()));
                            }
                        }
                        Some(slot) => match slot.parse::<usize>() {
                            Ok(slot) => {
                                let keys: Vec<String> = match parts.next() {
                                    Some(rest) => split_csv_keys(rest),
                                    None => Vec::new(),
                                };
                                for key in keys {
                                    meta.require_arg_keys.push((slot, key));
                                }
                            }
                            Err(_) => {}
                        },
                        None => {}
                    }
                }
                _ => {}
            }
        }
        meta
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sanitized-args:` names the argument slots a declared sanitizer
    /// validates; the list uses the same separators as `sanitizer:`.
    #[test]
    fn parse_sanitized_args() {
        let src =
            "// [frensense]\n// sanitizer: check\n// sanitized-args: 1, 2\n\nexport const x = 1;\n";
        let meta = FamilyMetadata::parse(src, "ts", 30);
        assert_eq!(meta.sanitizers, vec!["check".to_string()]);
        assert_eq!(meta.sanitized_args, vec![1, 2]);
    }

    /// Non-numbers are ignored and a repeated slot is kept once: a typo must
    /// not widen or silently reorder the declared set.
    #[test]
    fn parse_sanitized_args_ignores_junk_and_duplicates() {
        let src = "// [frensense]\n// sanitized-args: 0 slot 0\n\nexport const x = 1;\n";
        let meta = FamilyMetadata::parse(src, "ts", 30);
        assert_eq!(meta.sanitized_args, vec![0]);
    }
}

/// Every comment body in a file's first `head_lines` lines, with its 1-based
/// line number.
///
/// One reader for the three comment syntaxes the corpus writes:
///
/// * `#` line comments (Python and the shell family), `//` everywhere else;
/// * single-line HTML comments (`<!-- class: web.xss -->`);
/// * multi-line HTML comments (`<!--` … `-->`), which is how a template writes
///   an advisory block - an Angular template has no script block to hold a
///   `//` block, and Svelte's sits outside its `<script>`.
///
/// The extension is the registry's key, so a compound one (`component.html`)
/// selects the HTML form by suffix.
pub(crate) fn comment_bodies(source: &str, ext: &str, head_lines: usize) -> Vec<(usize, String)> {
    let hash_style = matches!(ext, "py" | "pyi" | "pyw");
    let line_prefixes: &[&str] = if hash_style {
        &["#", "//"]
    } else {
        &["//", "#"]
    };
    let mut out = Vec::new();
    let mut in_html = false;
    for (i, raw) in source.lines().take(head_lines).enumerate() {
        let t = raw.trim();
        if in_html {
            let (body, closes) = match t.strip_suffix("-->") {
                Some(rest) => (rest.trim(), true),
                None => (t, false),
            };
            if !body.is_empty() {
                out.push((i + 1, body.to_string()));
            }
            in_html = !closes;
            continue;
        }
        if let Some(rest) = t.strip_prefix("<!--") {
            let (body, closes) = match rest.trim().strip_suffix("-->") {
                Some(b) => (b.trim(), true),
                None => (rest.trim(), false),
            };
            if !body.is_empty() {
                out.push((i + 1, body.to_string()));
            }
            in_html = !closes;
            continue;
        }
        if let Some(rest) = line_prefixes.iter().find_map(|p| t.strip_prefix(p)) {
            out.push((i + 1, rest.trim().to_string()));
        }
    }
    out
}

/// Parse a declared slot list (`sanitized-args: 1, 2`): non-numbers are
/// ignored and a repeated slot is kept once, so a typo cannot widen the set.
fn parse_slots(value: &str) -> Vec<usize> {
    let mut slots: Vec<usize> = Vec::new();
    for slot in split_csv_keys(value) {
        if let Ok(slot) = slot.parse::<usize>() {
            if !slots.contains(&slot) {
                slots.push(slot);
            }
        }
    }
    slots
}

/// Split a declared list (`guard:`, `sanitizer:`, `expect:`): comma and/or
/// whitespace separated (`where`, `where,filter`, `where filter`).
fn split_csv_keys(rest: &str) -> Vec<String> {
    rest.split([',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The sink role and label slug a family's declaration implies.
///
/// A learned sink is published without a class of its own, and pack sanitizers
/// are role-gated, so the role has to come from what the family declared: its
/// `class:` (a `bug_classes.json` id) or, failing that, its `cwe:`. Both are
/// resolved through the card table the reporting path uses, so a sink cannot
/// be classified one way by the gate and another by the CLI. `None` means the
/// family names no resolvable class, and the sink stays unclassified rather
/// than guessing a role.
pub fn sink_role_for_metadata(meta: &FamilyMetadata) -> Option<(String, Option<String>)> {
    let resolved = meta
        .class
        .as_deref()
        .and_then(frensense_lang::rule_card::taint_class_for_class_id)
        .or_else(|| {
            meta.cwe
                .as_deref()
                .and_then(frensense_lang::rule_card::taint_class_for_cwe)
        })?;
    Some((resolved.0.tag().to_string(), Some(resolved.1.to_string())))
}
