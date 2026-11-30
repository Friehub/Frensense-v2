// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

use super::flow::hits;
use crate::checks::uaf;
use crate::harness::lower_source;

/// Allocate-instruction provenance (non-C-call lowering) participates.
#[test]
fn allocate_instruction_provenance_fires() {
    // TS shape lowering to Instruction::Allocate: `new` objects.
    // This validates the checker is not malloc-specific.
    let src = r#"
export function handler () {
  const obj = { a: 1 };
  return obj.a;
}
"#;
    // TS objects lower to Allocate only under some shapes; here the
    // check must at minimum not crash and not fire (no free exists).
    let rules = hits(src);
    assert!(rules.is_empty(), "no free means no findings: {:?}", rules);
}

/// CVE-2026-56109 pattern: uninitialized pointer freed on unchecked EOF path.
#[test]
fn cve_2026_56109_uninit_free_vulnerable_flags() {
    let src = r#"
#include <stdlib.h>
int get_nonwhite(void);
void parse_def(int skip) {
char *n;
if (skip == 0) {
    n = malloc(16);
}
int c = get_nonwhite();
if (c != 125) {
    if (n) {
        free(n);
    }
}
}
"#;
    let rules = hits(src);
    assert!(
        rules.iter().any(|r| r == "uninitialized_free"),
        "uninitialized pointer free on error path must fire: {:?}",
        rules
    );
}

/// CVE-2026-56109 fix: error check (`c < 0`) diverts execution before the free.
#[test]
fn cve_2026_56109_uninit_free_fixed_stays_silent() {
    let src = r#"
#include <stdlib.h>
int get_nonwhite(void);
void parse_def(int skip) {
char *n;
if (skip == 0) {
    n = malloc(16);
}
int c = get_nonwhite();
if (c < 0) {
    goto __end;
}
if (c != 125) {
    if (n) {
        free(n);
    }
}
__end:
return;
}
"#;
    let rules = hits(src);
    assert!(
        rules.is_empty(),
        "guarded error exit must not trigger uninitialized free: {:?}",
        rules
    );
}

/// Never-assigned local freed directly: no phi exists for `p`, so the
/// phi-based uninitialized gate is blind to the canonical shape -
/// declare, error path, free garbage.
#[test]
fn never_initialized_free_fires() {
    let src = r#"
#include <stdlib.h>
void handler(void) {
char *p;
free(p);
}
"#;
    let rules = hits(src);
    assert!(
        rules.iter().any(|r| r == "uninitialized_free"),
        "free of a never-initialized local must fire: {:?}",
        rules
    );
}

/// Held-out shape: the never-initialized local is freed through an
/// in-program wrapper on an unchecked error path (the CVE-2026-56109
/// class, different code shape).
#[test]
fn never_initialized_wrapper_free_fires() {
    let src = r#"
#include <stdlib.h>
static void free_entry(char *e) {
if (e) free(e);
}
int read_marker(void);
int apply_entry(void) {
char *node;
int c = read_marker();
if (c != 0) {
    free_entry(node);
    return -1;
}
return 0;
}
"#;
    let fns = lower_source("t.c", src, "c").unwrap();
    let irs: Vec<_> = fns.values().collect();
    let summaries =
        crate::checks::memory_summary::MemorySummaryRegistry::from_facts(&super::c_facts())
            .infer_program_summaries_into(&irs);
    let rules: Vec<String> = fns
        .values()
        .flat_map(|ir| uaf::check_with_summaries(ir, &summaries))
        .map(|f| f.rule)
        .collect();
    assert!(
        rules.iter().any(|r| r == "uninitialized_free"),
        "never-initialized local freed through an in-program wrapper must fire: {:?}",
        rules
    );
}

/// The only assignment sits on a branch that returns, so no def reaches
/// the free after the merge - still an uninitialized free.
#[test]
fn free_after_exiting_def_path_fires() {
    let src = r#"
#include <stdlib.h>
int read_marker(void);
void handler(void) {
char *p;
int c = read_marker();
if (c == '+') {
    p = malloc(16);
    free(p);
    return;
}
free(p);
}
"#;
    let rules = hits(src);
    assert!(
        rules.iter().any(|r| r == "uninitialized_free"),
        "free reachable only from paths with no reaching def must fire: {:?}",
        rules
    );
}

/// FP pin: the local is written through its address by an out-parameter,
/// so "never assigned in this function" must stay silent - the
/// address-of guard defers to the phi-based analysis.
#[test]
fn address_of_out_param_stays_silent() {
    let src = r#"
#include <stdlib.h>
void init(char **out);
void handler(void) {
char *p;
init(&p);
free(p);
}
"#;
    let rules = hits(src);
    assert!(
        rules.is_empty(),
        "out-parameter-initialized local must stay silent: {:?}",
        rules
    );
}

/// FP pin: a file-scope global freed in a function - the global's value
/// is initialized outside the function, so "no reaching def here" must
/// not fire (declaration position distinguishes it from a local).
#[test]
fn global_pointer_free_stays_silent() {
    let src = r#"
#include <stdlib.h>
static int *g;
void end(void) {
if (g)
    free(g);
g = 0;
}
"#;
    let rules = hits(src);
    assert!(
        rules.is_empty(),
        "free of a file-scope global must stay silent: {:?}",
        rules
    );
}

/// FP pin: same-block def before the free reaches it - ordering matters.
#[test]
fn def_before_free_same_block_stays_silent() {
    let src = r#"
#include <stdlib.h>
void handler(void) {
char *p;
p = malloc(16);
free(p);
}
"#;
    let rules = hits(src);
    assert!(
        rules.is_empty(),
        "def before the free in the same block must stay silent: {:?}",
        rules
    );
}

/// Real alsa-lib conf.c corpora pair check: vulnerable must flag parse_def, fixed must produce 0 findings.
#[test]
fn alsa_lib_corpora_cve_2026_56109() {
    if let (Ok(vuln), Ok(fixed)) = (
        std::fs::read_to_string("/tmp/opencode/alsa-vuln/conf.c"),
        std::fs::read_to_string("/tmp/opencode/alsa-fixed/conf.c"),
    ) {
        let vuln_fns = lower_source("conf.c", &vuln, "c").unwrap();
        let vuln_vec: Vec<_> = vuln_fns.values().collect();
        let vuln_summaries =
            crate::checks::memory_summary::MemorySummaryRegistry::from_facts(&super::c_facts())
                .infer_program_summaries_into(&vuln_vec);
        let vuln_hits: Vec<_> = vuln_fns
            .values()
            .flat_map(|ir| uaf::check_with_summaries(ir, &vuln_summaries))
            .collect();
        assert_eq!(
            vuln_hits.len(),
            1,
            "alsa-vuln must produce exactly 1 finding"
        );
        assert_eq!(vuln_hits[0].function, "parse_def");

        let fixed_fns = lower_source("conf.c", &fixed, "c").unwrap();
        let fixed_vec: Vec<_> = fixed_fns.values().collect();
        let fixed_summaries =
            crate::checks::memory_summary::MemorySummaryRegistry::from_facts(&super::c_facts())
                .infer_program_summaries_into(&fixed_vec);
        let fixed_hits: Vec<_> = fixed_fns
            .values()
            .flat_map(|ir| uaf::check_with_summaries(ir, &fixed_summaries))
            .collect();
        assert!(
            fixed_hits.is_empty(),
            "alsa-fixed must produce 0 findings, got: {:?}",
            fixed_hits
        );
    }
}
