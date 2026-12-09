// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Tests for `telemetry.rs`, kept beside it so the module stays readable.

use super::{
    Cap, GraphSize, MISSED_CALLEE_TRACKED, REPORT_SAMPLE, ScanTelemetry, TaintFunnel, drain_caps,
};

/// The CLI scans one group per language family and merges the results: a
/// group that walked no calls must not erase another group's counters, and
/// the partition has to survive the fold.
#[test]
fn merge_adds_the_graph_size_and_the_funnel() {
    let mut a = ScanTelemetry {
        graph: GraphSize::new(3, 10, 12, 2),
        // 1 + 2 + 0 skipped + 4 unmatched + 2 sinks = 9 examined.
        funnel: TaintFunnel::new(9, (1, 2, 0), 4, 2),
        ..ScanTelemetry::default()
    };
    let b = ScanTelemetry {
        graph: GraphSize::new(5, 20, 25, 7),
        // 0 + 1 + 3 skipped + 5 unmatched + 2 sinks = 11 examined.
        funnel: TaintFunnel::new(11, (0, 1, 3), 5, 2),
        ..ScanTelemetry::default()
    };

    a.merge(b);

    assert_eq!(a.graph.functions, 8);
    assert_eq!(a.graph.nodes, 30);
    assert_eq!(a.graph.edges, 37);
    assert_eq!(a.graph.cross_edges, 9);
    assert_eq!(a.funnel.calls_examined, 20);
    assert_eq!(a.funnel.skipped(), 7);
    assert_eq!(a.funnel.not_a_sink, 9);
    assert_eq!(a.funnel.sink_calls, 4);
    assert_eq!(
        a.funnel.calls_examined,
        a.funnel.skipped() + a.funnel.not_a_sink + a.funnel.sink_calls,
        "the partition must survive the merge"
    );

    // A group that analysed nothing contributes nothing.
    a.merge(ScanTelemetry::default());
    assert_eq!(a.graph.nodes, 30);
    assert_eq!(a.funnel.calls_examined, 20);
}

/// The funnel names the callees it rejected, and a per-group fold sums
/// the same name instead of duplicating it.
#[test]
fn the_funnel_names_and_merges_the_callees_it_rejected() {
    let mut a = TaintFunnel::default();
    a.record_unmatched("read");
    a.record_unmatched("read");
    a.record_unmatched("noop");

    let mut b = TaintFunnel::default();
    b.record_unmatched("read");
    b.record_unmatched("deserialize");

    a.merge(&b);

    assert_eq!(a.not_a_sink, 5);
    let top: Vec<(&str, usize)> = a
        .top_unmatched()
        .into_iter()
        .map(|entry| (entry.callee.as_str(), entry.calls))
        .collect();
    assert_eq!(
        top,
        vec![("read", 3), ("deserialize", 1), ("noop", 1)],
        "busiest first, then by name: {top:?}"
    );
}

/// The tracked list is bounded so a wide vocabulary cannot turn every
/// report into a name dump; the count it explains is not.
#[test]
fn the_tracked_callee_list_is_bounded_and_the_count_is_not() {
    let mut wide = TaintFunnel::default();
    for i in 0..(MISSED_CALLEE_TRACKED + 5) {
        wide.record_unmatched(&format!("callee_{i}"));
    }
    assert_eq!(
        wide.not_a_sink,
        MISSED_CALLEE_TRACKED + 5,
        "every rejected call is counted, even when its name is not kept"
    );
    assert_eq!(wide.unmatched_callees.len(), MISSED_CALLEE_TRACKED);
    assert_eq!(
        wide.top_unmatched().len(),
        REPORT_SAMPLE,
        "the report keeps only the busiest handful"
    );

    // Folding a second wide group in cannot grow the list past the bound.
    let mut other = TaintFunnel::default();
    for i in 0..MISSED_CALLEE_TRACKED {
        other.record_unmatched(&format!("other_{i}"));
    }
    wide.merge(&other);
    assert_eq!(wide.unmatched_callees.len(), MISSED_CALLEE_TRACKED);
    assert_eq!(
        wide.top_unmatched()[0].callee,
        "callee_0",
        "every count is tied, so the name decides the order"
    );
}

/// The caps that used to truncate silently must reach the report with
/// their stable ids, and a drain must reset them for the next scan.
#[test]
fn formerly_silent_caps_reach_the_report() {
    let _ = drain_caps();

    Cap::UafWalkNodes.record();
    Cap::UafWalkNodes.record();
    Cap::UafCalleeScanNodes.record();
    Cap::SsaDegraded.record();

    let hits = drain_caps();
    let hits_for = |id: &str| hits.iter().find(|hit| hit.cap == id).map(|hit| hit.hits);
    assert_eq!(hits_for("uaf_walk_nodes"), Some(2));
    assert_eq!(hits_for("uaf_callee_scan_nodes"), Some(1));
    assert_eq!(hits_for("ssa_degraded"), Some(1));
    assert!(drain_caps().is_empty(), "drain resets every cap counter");
}
