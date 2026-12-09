// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Which sink signature answers for a call: the package-exact entry, the
//! decorated sibling of a taught operation, or a sibling *package* of the same
//! category.
//!
//! Split out of `signatures.rs`: every rule here reasons about the same two
//! inputs (the call site's resolved origin and its language), so they stay
//! together rather than in three places across the matcher.

use super::signatures::scoped_lookup;
use super::{FactTable, SinkSignature};
use crate::analysis::taint::role::SinkRole;

/// What origin resolution knows about the call site, as the fact layer reads
/// it (#241).
///
/// The API boundary passes `Option<&str>`, which cannot say whether "no
/// package" means *unknown* (recall-safe: the universal twin may still arm) or
/// *known to be a different package* (precision-safe: a name that carries a
/// package-scoped fact must not arm through its bare twin). This enum is that
/// distinction, and it is what lets package scoping suppress anything at all:
/// while a resolved origin that missed fell back to the bare twin, a
/// `(package, call)` fact plus its universal sibling was a no-op.
///
/// Decision matrix (`find` scoped to `@nestjs/mongoose`, also bare):
///
/// | scoped fact | bare twin | origin | armed |
/// |---|---|---|---|
/// | yes | no | matching | yes |
/// | yes | no | other | no |
/// | yes | no | unknown | no |
/// | yes | yes | matching | yes |
/// | yes | yes | other | **no** |
/// | yes | yes | unknown | yes (recall) |
/// | no | yes | any | yes |
///
/// Unknown origin keeps the bare twin on purpose: a fully-qualified call with
/// no resolvable import (`sqlx::query(..)`, a receiver built by a helper) is a
/// true positive today, and origin resolution has to stay conservative about
/// claiming it knows better.
///
/// This layer sees only the package, so the walker sends `Some` for a
/// *resolved* origin (an import or factory named it) and `None` for one that
/// was merely inferred from the receiver's spelling; that provenance decision
/// lives in `walk::sink::Origin` and is what keeps a guess from suppressing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SinkOrigin<'a> {
    /// No package resolved for this call or its extent.
    Unknown,
    /// The call/extent resolved to this package.
    Known(&'a str),
}

impl<'a> SinkOrigin<'a> {
    /// Read the boundary's `Option<&str>` as the model above.
    pub(crate) const fn from_package(package: Option<&'a str>) -> Self {
        match package {
            Some(pkg) => Self::Known(pkg),
            None => Self::Unknown,
        }
    }
}

impl FactTable {
    /// Sink signature for a call, package-aware.
    ///
    /// Scoping semantics (zero-FP): a fact installed under `(package, call)`
    /// matches ONLY when the origin names that package or a sibling package of
    /// the same category. A resolved origin that names something else matches
    /// nothing for a name that carries a scoped fact - not another package's
    /// row, and not the name's universal twin; that is what keeps a bundle
    /// fact like `(@prisma/client).$queryRawUnsafe` from firing on a local
    /// object whose method happens to share the name, and what makes scoping a
    /// name with a bare twin suppress instead of decorate (#241).
    ///
    /// Origin unknown keeps universal + this-language facts only, the
    /// recall-safe half of the same rule (see [`SinkOrigin`]).
    pub(crate) fn sink_signature_scoped(
        &self,
        call: &str,
        origin_package: Option<&str>,
        language: Option<&str>,
    ) -> Option<&SinkSignature> {
        self.sink_signature_for_origin(call, SinkOrigin::from_package(origin_package), language)
    }

    /// [`Self::sink_signature_scoped`] with the origin model explicit.
    pub(crate) fn sink_signature_for_origin(
        &self,
        call: &str,
        origin: SinkOrigin<'_>,
        language: Option<&str>,
    ) -> Option<&SinkSignature> {
        if let SinkOrigin::Known(pkg) = origin {
            if let Some(sig) = scoped_lookup(&self.scoped_sink_signatures, pkg, call) {
                return Some(sig);
            }
            // Decorated sibling of a taught operation (`extractAllToAsync`
            // for `extractAllTo`) is the same sink under the same package.
            if let Some(base) = super::mirror_call_base(call)
                && let Some(sig) = scoped_lookup(&self.scoped_sink_signatures, pkg, base)
            {
                return Some(sig);
            }
            // Same-kind sibling package: the risk follows what the language
            // says the library is. `sqlite3.execute` taught the query-string
            // layout; a MySQL driver's `execute` takes it the same way.
            if let Some(lang) = language
                && let Some(sig) = self.category_sink_signature(lang, pkg, call)
            {
                return Some(sig);
            }
            if self.has_scoped_sink_declaration(call) {
                // Known-different origin: the fact does not apply here, and
                // falling through to the name's universal twin would make the
                // scoped row decorative. Stay silent.
                return None;
            }
        }
        // Origin unknown: universal + this language's facts only (same rule
        // as sanitizers - a package-scoped fact applies only under a
        // confirmed origin). Scope-separated callees
        // (`std::fs::read_to_string`) fall back through their `::` suffixes
        // exactly like [`Self::sink_signature`], so a qualified call matches
        // the bare callable entry when no qualified shape was declared
        // (WI-11); exact matches keep precedence.
        self.sink_signature_for_language(call, language)
    }

    /// Whether any package-scoped fact declares `call` (directly or as a
    /// decorated sibling's base).
    ///
    /// Scoped rows are not yet language-keyed (#240), so this answers for the
    /// whole table; the check is what decides whether a known-different origin
    /// suppresses the name.
    pub(crate) fn has_scoped_sink_declaration(&self, call: &str) -> bool {
        self.scoped_sink_signatures.iter().any(|((_, scoped), _)| {
            scoped == call || super::mirror_call_base(call) == Some(scoped.as_str())
        })
    }

    /// The signature a *sibling package* proved for `call`, when no entry
    /// names this package.
    ///
    /// A sink fact is proven for one package (`sqlite3.execute`), but the risk
    /// follows the kind of library the language classifies it into: a MySQL
    /// driver's `execute` takes the query string at the same slot, the same
    /// way. Only a member name a fact already proved is generalised, and only
    /// across packages the language places in the same
    /// [`PackageCategory`](frensense_lang::spec::PackageCategory), so no call
    /// is armed on its category alone - the argument layout, the role and the
    /// label all come from the measured fact. Ties break on the package name
    /// so a scan stays deterministic.
    pub(super) fn category_sink_signature<'a>(
        &'a self,
        language: &str,
        origin_package: &str,
        call: &str,
    ) -> Option<&'a SinkSignature> {
        let spec = frensense_lang::registry::LanguageRegistry::global().for_name(language)?;
        let category = spec.package_category(origin_package)?;
        self.scoped_sink_signatures
            .iter()
            .filter(|((pkg, scoped_call), _)| {
                scoped_call == call && spec.package_category(pkg) == Some(category)
            })
            .min_by(|((a, _), _), ((b, _), _)| a.cmp(b))
            .map(|(_, sig)| sig)
    }
}

impl FactTable {
    /// Attach store-sink base kinds to an already-installed signature.
    ///
    /// The hint rides in the bundle's payload side table (v10+), keyed by
    /// `(call, package)`, because no entry variant carries it. Returns `false`
    /// when no signature is installed for that key, so a stale table is
    /// visible instead of silent.
    pub(crate) fn qualify_sink_base_kinds(
        &mut self,
        call: &str,
        package: Option<&str>,
        kinds: &[String],
    ) -> bool {
        // A pack installs `LanguageSink` signatures into the per-language
        // tables, so a lookup can resolve to any of them: hint every copy.
        let mut hit = false;
        if package.is_none() {
            if let Some(sig) = self.sink_signatures.get_mut(call) {
                sig.base_kinds = kinds.to_vec();
                hit = true;
            }
            for table in self.lang_sink_signatures.values_mut() {
                if let Some(sig) = table.get_mut(call) {
                    sig.base_kinds = kinds.to_vec();
                    hit = true;
                }
            }
        } else if let Some(pkg) = package
            && let Some(sig) = self
                .scoped_sink_signatures
                .get_mut(&(pkg.to_string(), call.to_string()))
        {
            sig.base_kinds = kinds.to_vec();
            hit = true;
        }
        hit
    }
}

impl FactTable {
    /// Attach the role and label a learned sink was taught with.
    ///
    /// A learned sink signature is built neutral (`SinkRole::Other`, no
    /// label), and pack sanitizers are role-gated: `int(x)` cuts an execution
    /// sink, `secure_filename(x)` only cuts a path sink. A learned sink with
    /// no role is therefore cut by nothing, which is why a family whose
    /// negative proves a real sanitizer could never publish - the negative
    /// kept alerting under the all-args sink.
    ///
    /// The role rides in the payload's versioned side table (v11+), keyed by
    /// `(call, package)`, because no entry variant carries it. Returns `false`
    /// when no signature is installed for that key, so a stale table is
    /// visible instead of silent.
    pub(crate) fn qualify_sink_role(
        &mut self,
        call: &str,
        package: Option<&str>,
        role: SinkRole,
        label: Option<&str>,
    ) -> bool {
        let apply = |sig: &mut SinkSignature| {
            sig.role = role;
            sig.label = label.map(str::to_string);
        };
        let mut hit = false;
        if package.is_none() {
            if let Some(sig) = self.sink_signatures.get_mut(call) {
                apply(sig);
                hit = true;
            }
            for table in self.lang_sink_signatures.values_mut() {
                if let Some(sig) = table.get_mut(call) {
                    apply(sig);
                    hit = true;
                }
            }
        } else if let Some(pkg) = package
            && let Some(sig) = self
                .scoped_sink_signatures
                .get_mut(&(pkg.to_string(), call.to_string()))
        {
            apply(sig);
            hit = true;
        }
        hit
    }

    /// Apply a whole `(call, package, role, label)` table, as a bundle payload
    /// carries it. Returns how many installed signatures it reached.
    pub fn apply_sink_roles<'a, I>(&mut self, scopes: I) -> usize
    where
        I: IntoIterator<Item = (&'a str, Option<&'a str>, SinkRole, Option<&'a str>)>,
    {
        scopes
            .into_iter()
            .filter(|(call, package, role, label)| {
                self.qualify_sink_role(call, *package, *role, *label)
            })
            .count()
    }
}

impl FactTable {
    /// Apply a whole `(call, package, kinds)` table, as a bundle payload
    /// carries it. Returns how many installed signatures it reached.
    pub fn apply_sink_base_kinds<'a, I>(&mut self, scopes: I) -> usize
    where
        I: IntoIterator<Item = (&'a str, Option<&'a str>, &'a [String])>,
    {
        scopes
            .into_iter()
            .filter(|(call, package, kinds)| self.qualify_sink_base_kinds(call, *package, kinds))
            .count()
    }
}

#[cfg(test)]
mod role_tests {
    use super::*;

    fn table() -> FactTable {
        let mut t = FactTable::default();
        t.sink_signatures
            .insert("rawQuery".to_string(), SinkSignature::all_args("rawQuery"));
        t.scoped_sink_signatures.insert(
            ("pg".to_string(), "execute".to_string()),
            SinkSignature::all_args("execute"),
        );
        t.lang_sink_signatures
            .entry("javascript".to_string())
            .or_default()
            .insert("learned".to_string(), SinkSignature::all_args("learned"));
        t
    }

    /// A learned sink is installed neutral; the bundle's role table has to reach
    /// every copy a lookup can resolve to, or a `.ts` scan keeps an `Other` sink
    /// that no role-gated sanitizer cuts.
    #[test]
    fn a_role_reaches_every_installed_copy() {
        let mut t = table();
        assert!(t.qualify_sink_role("rawQuery", None, SinkRole::Execution, Some("sql")));
        let sig = &t.sink_signatures["rawQuery"];
        assert_eq!(sig.role, SinkRole::Execution);
        assert_eq!(sig.label.as_deref(), Some("sql"));

        assert!(t.qualify_sink_role("learned", None, SinkRole::Execution, None));
        assert_eq!(
            t.lang_sink_signatures["javascript"]["learned"].role,
            SinkRole::Execution
        );

        assert!(t.qualify_sink_role("execute", Some("pg"), SinkRole::Execution, None));
        assert_eq!(
            t.scoped_sink_signatures[&("pg".to_string(), "execute".to_string())].role,
            SinkRole::Execution
        );
    }

    /// A stale or mistyped table entry is visible, not silent: nothing is
    /// installed under that key, so the caller can report it.
    #[test]
    fn a_role_for_an_absent_signature_reports_a_miss() {
        let mut t = table();
        assert!(!t.qualify_sink_role("notTaught", None, SinkRole::Execution, None));
        assert!(!t.qualify_sink_role("rawQuery", Some("pg"), SinkRole::Execution, None));
    }

    /// The tag round-trips, and an unknown tag is `None` rather than `Other`:
    /// defaulting would silently recreate the unclassified sink the table
    /// exists to avoid.
    #[test]
    fn tags_round_trip_and_unknown_tags_do_not() {
        for role in [
            SinkRole::Execution,
            SinkRole::Resource,
            SinkRole::Storage,
            SinkRole::Crypto,
            SinkRole::Response,
            SinkRole::Xss,
            SinkRole::Validation,
            SinkRole::Other,
        ] {
            assert_eq!(SinkRole::from_tag(role.tag()), Some(role));
        }
        assert_eq!(SinkRole::from_tag("nonsense"), None);
    }
}
