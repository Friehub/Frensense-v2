// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::*;

/// Package scoping is only real when a resolved origin that is *known to be
/// something else* stops a name's universal twin from arming (#241). With the
/// old fallback, `(package, call)` plus a bare twin changed nothing, so a
/// conversion to package scoping was a no-op by construction. These are the
/// rows of the decision matrix documented on `SinkOrigin`.
mod origin_model_tests {
    use super::*;
    use crate::analysis::taint::facts::sink_scope::SinkOrigin;

    const PKG: &str = "@nestjs/mongoose";

    /// A table with `find` scoped to [`PKG`] and, optionally, the bare twin a
    /// pack row would also declare.
    fn table(bare_twin: bool) -> FactTable {
        let mut t = FactTable::default();
        if bare_twin {
            LearnedFactEntry::Sink {
                call: "find".into(),
                package: None,
                dangerous_args: Default::default(),
                binding_args_safe: false,
            }
            .apply(&mut t);
        }
        LearnedFactEntry::Sink {
            call: "find".into(),
            package: Some(PKG.into()),
            dangerous_args: Default::default(),
            binding_args_safe: false,
        }
        .apply(&mut t);
        t
    }

    fn armed(t: &FactTable, origin: Option<&str>) -> bool {
        t.is_sink_call_scoped("find", None, origin, Some("javascript"))
    }

    #[test]
    fn scoped_fact_arms_under_its_own_origin() {
        assert!(armed(&table(false), Some(PKG)));
        assert!(armed(&table(true), Some(PKG)));
    }

    #[test]
    fn scoped_fact_is_silent_under_a_different_origin() {
        assert!(!armed(&table(false), Some("lodash")));
        assert!(
            !armed(&table(true), Some("lodash")),
            "a bare twin must not resurrect a fact whose origin is another package"
        );
    }

    #[test]
    fn scoped_fact_keeps_its_bare_twin_when_the_origin_is_unknown() {
        assert!(
            armed(&table(true), None),
            "no origin is not evidence of a different package: recall-safe fallback is the decision"
        );
        assert!(!armed(&table(false), None), "no bare twin to fall back to");
    }

    #[test]
    fn an_unscoped_name_still_arms_on_any_origin() {
        let mut t = FactTable::default();
        LearnedFactEntry::Sink {
            call: "system".into(),
            package: None,
            dangerous_args: Default::default(),
            binding_args_safe: false,
        }
        .apply(&mut t);
        for origin in [None, Some("lodash"), Some("fs")] {
            assert!(
                t.is_sink_call_scoped("system", None, origin, Some("javascript")),
                "scoping another name must not silence this one"
            );
        }
    }

    #[test]
    fn boundary_option_reads_as_the_origin_model() {
        assert!(matches!(
            SinkOrigin::from_package(None),
            SinkOrigin::Unknown
        ));
        assert!(matches!(
            SinkOrigin::from_package(Some(PKG)),
            SinkOrigin::Known("@nestjs/mongoose")
        ));
    }
}
