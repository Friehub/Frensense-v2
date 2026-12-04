// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Vue 3, Vue Router, and Pinia provider vocabulary.
//!
//! Covers:
//! - `vue-router` / `@vue/router`: `navigateTo`, `router.push`, `router.replace`, `useRoute`, `useRouter`
//! - `vue`: reactivity wrappers (`ref`, `reactive`, `computed`, `toRef`, `toRefs`)
//! - `pinia`: `defineStore` state management
use crate::vocab::PackageSinkTable;

use crate::role_map::{PropagatorRule, SinkLabel};

/// Package-scoped sinks for Vue and Vue Router (`call`, `package`, `label`).
pub(super) static VUE_PACKAGE_SCOPED_SINKS: PackageSinkTable = &[
    ("navigateTo", "vue-router", SinkLabel::OpenRedirect, &[0]),
    ("router.push", "vue-router", SinkLabel::OpenRedirect, &[0]),
    (
        "router.replace",
        "vue-router",
        SinkLabel::OpenRedirect,
        &[0],
    ),
    ("navigateTo", "@vue/router", SinkLabel::OpenRedirect, &[0]),
    ("router.push", "@vue/router", SinkLabel::OpenRedirect, &[0]),
    (
        "router.replace",
        "@vue/router",
        SinkLabel::OpenRedirect,
        &[0],
    ),
];

/// Source patterns for Vue Router route objects and composition hooks.
pub(super) static VUE_SOURCE_PATTERNS: &[&str] = &[
    "route.params",
    "route.query",
    "route.hash",
    "route.fullPath",
    "useRoute",
    "useRouter",
];

/// Propagator rules for Vue reactivity wrappers and Pinia stores.
pub(super) static VUE_PROPAGATORS: &[PropagatorRule] = &[
    PropagatorRule {
        call: "ref",
        tainted_arg: Some(0),
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "reactive",
        tainted_arg: Some(0),
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "computed",
        tainted_arg: Some(0),
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "toRef",
        tainted_arg: Some(0),
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "toRefs",
        tainted_arg: Some(0),
        tainted_receiver: false,
    },
    PropagatorRule {
        call: "defineStore",
        tainted_arg: Some(1),
        tainted_receiver: false,
    },
];
