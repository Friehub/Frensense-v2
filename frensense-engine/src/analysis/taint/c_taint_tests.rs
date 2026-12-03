// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

#[cfg(test)]
mod c_taint_tests {
    use crate::analysis::forward::ProgramSvfg;
    use crate::analysis::taint::config::TaintConfig;
    use crate::analysis::taint::engine::{BackwardTaintEngine, BackwardVerdict};
    use crate::harness::lower_source;
    use crate::ir::function::FunctionIR;
    use rustc_hash::FxHashMap;

    /// `argv` is the process command line only in `main`. In any other
    /// function it is an ordinary parameter (redis: `robj **argv` of a client
    /// command, `sds *argv` of a config line), and treating it as attacker
    /// input produced path-traversal findings with the wrong source.
    fn run_c(src: &str) -> Vec<super::super::engine::SinkFinding> {
        let fns = lower_source("t.c", src, "c").expect("lower");
        let owned: Vec<FunctionIR> = fns.into_values().collect();
        let mut statics: FxHashMap<String, &FunctionIR> = FxHashMap::default();
        for ir in &owned {
            statics.insert(ir.name.clone(), ir);
        }
        let (mut config, facts) = crate::analysis::taint::facts::seeded_tables(["c"]);
        config.sinks.insert("system".into());
        config.sinks.insert("open".into());
        config.sources.insert("argv".into());
        let prog = ProgramSvfg::new_with_facts(&statics, &config, &facts);
        let mut engine = BackwardTaintEngine::new(&prog, &config).with_fact_table(&facts);
        engine.run();
        engine.findings
    }

    fn vulnerable(f: &[super::super::engine::SinkFinding]) -> usize {
        f.iter()
            .filter(|f| f.verdict == BackwardVerdict::Vulnerable)
            .count()
    }

    #[test]
    fn c_argv_is_a_source_only_in_main() {
        let src = "void helper(char **argv) { system(argv[1]); }\n\
                   int main(int argc, char **argv) { return 0; }\n";
        assert_eq!(
            vulnerable(&run_c(src)),
            0,
            "non-main `argv` is a plain parameter"
        );
    }

    #[test]
    fn c_main_argv_reaches_a_sink_through_a_call() {
        let src = "static void run(char *c) { system(c); }\n\
                   int main(int argc, char **argv) { run(argv[1]); return 0; }\n";
        assert_eq!(
            vulnerable(&run_c(src)),
            1,
            "main's argv must still flow to the sink"
        );
    }

    #[test]
    fn c_length_and_fresh_allocation_do_not_carry_taint() {
        let src = "char *copy(const char *s) { return malloc(strlen(s) + 1); }\n\
                   int main(int argc, char **argv) {\n\
                     char *a = copy(argv[1]);\n\
                     open(a, 0);\n\
                     return 0;\n\
                   }\n";
        assert_eq!(
            vulnerable(&run_c(src)),
            0,
            "a new buffer sized from argv is not argv"
        );
    }

    #[test]
    fn c_strcpy_destination_preserves_taint_for_later_use() {
        let src = r#"
            int system(const char *command);
            char *strcpy(char *dst, const char *src);
            int main(int argc, char **argv) {
                char dst[128];
                strcpy(dst, argv[1]);
                system(dst);
                return 0;
            }
        "#;
        let findings = run_c(src);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| {
                    finding.verdict == BackwardVerdict::Vulnerable && finding.sink == "system"
                })
                .count(),
            1,
            "strcpy must taint dst's later use: {findings:?}"
        );
    }

    #[test]
    fn c_strcat_destination_preserves_taint() {
        let src = r#"
            int system(const char *command);
            char *strcat(char *dst, const char *src);
            int main(int argc, char **argv) {
                char dst[256];
                strcat(dst, argv[1]);
                system(dst);
                return 0;
            }
        "#;
        let findings = run_c(src);
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.verdict == BackwardVerdict::Vulnerable && f.sink == "system")
                .count(),
            1,
            "c_strcat_destination_preserves_taint: {findings:?}"
        );
    }

    #[test]
    fn c_snprintf_source_argument_taints_destination() {
        let src = r#"
            int system(const char *command);
            int snprintf(char *dst, unsigned long n, const char *fmt, ...);
            int main(int argc, char **argv) {
                char dst[256];
                snprintf(dst, sizeof dst, "ls %s", argv[1]);
                system(dst);
                return 0;
            }
        "#;
        let findings = run_c(src);
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.verdict == BackwardVerdict::Vulnerable && f.sink == "system")
                .count(),
            1,
            "c_snprintf_source_argument_taints_destination: {findings:?}"
        );
    }

    #[test]
    fn c_copy_into_offset_destination_preserves_taint() {
        let src = r#"
            int system(const char *command);
            char *strcpy(char *dst, const char *src);
            int main(int argc, char **argv) {
                char dst[256];
                strcpy(dst + 3, argv[1]);
                system(dst);
                return 0;
            }
        "#;
        let findings = run_c(src);
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.verdict == BackwardVerdict::Vulnerable && f.sink == "system")
                .count(),
            1,
            "c_copy_into_offset_destination_preserves_taint: {findings:?}"
        );
    }

    #[test]
    fn unknown_verdict_names_the_value_the_engine_could_not_resolve() {
        let src = r#"
            int system(const char *command);
            char *mystery(void);
            void run(void) {
                char *p = mystery();
                system(p);
            }
        "#;
        let findings = run_c(src);
        let sink = findings
            .iter()
            .find(|f| f.sink == "system" && f.verdict == BackwardVerdict::Unknown)
            .unwrap_or_else(|| panic!("expected an unknown system sink: {findings:?}"));
        assert!(
            sink.cut_sites
                .iter()
                .any(|c| c.kind == "external-call" && c.detail == "mystery"),
            "stop site must name the external callee: {:?}",
            sink.cut_sites
        );
    }
}
