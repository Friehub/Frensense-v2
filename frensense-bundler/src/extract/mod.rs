// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Fact extraction from positive/negative corpus pairs (§9).
//!
//! Replaces the old shape/fingerprint pipeline. For every corpus family:
//!
//! 1. Scan positives and negatives through the **shared engine harness**
//!    (`engine::data_flow::scan`) under the language specs of the family's
//!    own extensions - exactly the tables the consumer CLI scans with.
//! 2. Compute the delta: sink/sanitizer candidates from how taint moves (or
//!    fails to move) through each variant.
//! 3. **Replay gate**: apply candidate facts, re-scan the family; publish a
//!    fact only if the family separates (positives alert, negatives don't)
//!    and no other family's negatives newly alert.
//! 4. Publish with `support` = number of variants that voted. support >= 2 is
//!    `confirmed`, otherwise `provisional`.

pub mod call_analysis;
pub mod candidate;
pub(crate) mod corpus_block;
pub mod facts_file;
pub mod family;
pub mod gate;
mod joint;
mod learn_report;
pub mod metadata;
pub mod noise;
mod pipeline;
pub mod propose;
mod publication;
mod scope;
mod shape;
mod tables;
mod trial_cache;
mod votes;

#[cfg(test)]
mod expect_identity_tests;
#[cfg(test)]
pub mod tests;

pub use call_analysis::{
    collect_calls, cross_function_helper, defined_function_names, extract_call_arg_literals,
    variant_has_range_check_on_call, CallShape,
};
pub use candidate::{apply_candidate, fact_key, Candidate};
pub use facts_file::DeclaredFact;
pub use family::{group_families, Family, FamilyMetadata, LearnedFact};
pub use gate::{alerts, alerts_with_cwe, scan_variant, separates, PreparedFamily};
pub use metadata::sink_role_for_metadata;
pub use noise::{guard_priority, is_exception_name, looks_taint_relevant};
pub use propose::{propose, propose_with_trace};

pub use pipeline::{extract_facts, extract_facts_with_declared, extract_facts_with_tables};
use publication::{publish_fact, vote_key};
pub use tables::family_tables;
