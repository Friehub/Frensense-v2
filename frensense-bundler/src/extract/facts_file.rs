// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! `facts.txt`: declarative facts, one per line, each naming the corpus
//! family that must justify it.
//!
//! Models-as-data, without abandoning verification: the file states *what*
//! the framework models (`source acme_web.query_param`, `sink acme_db.run
//! args=0 class=inj.sql`), and the bundler replays that statement against the
//! family through the same gate every mined candidate goes through. A line
//! whose family does not separate under it publishes nothing.
//!
//! Grammar (whitespace separated, `#` starts a comment):
//!
//! ```text
//! sink      family=<id> call=<name> [package=<pkg>] [args=0,1] class=<class> [url=<link>]
//! source    family=<id> call=<name> [package=<pkg>] [class=<class>] [url=<link>]
//! sanitizer family=<id> call=<name> [package=<pkg>] [args=0,1] class=<class> [url=<link>]
//! propagator family=<id> call=<name> [package=<pkg>] [args=0,1] [class=<class>] [url=<link>]
//! ```
//!
//! `args` names the argument slots: for a sink the dangerous slots, for a
//! sanitizer the slots it validates, for a propagator the slots whose taint
//! reaches the result. Omitted means "every slot" for a sink and "none
//! declared" elsewhere.

use std::path::Path;

use super::candidate::Candidate;

/// One declared fact plus the family that has to prove it.
#[derive(Debug, Clone)]
pub struct DeclaredFact {
    pub family: String,
    pub candidate: Candidate,
}

/// Read `<corpus>/facts.txt`. A corpus without the file declares nothing.
pub fn load(corpus: &Path) -> Result<Vec<DeclaredFact>, String> {
    let path = corpus.join("facts.txt");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Parse the declared-fact file. Every error names the line it came from.
pub fn parse(text: &str) -> Result<Vec<DeclaredFact>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let kind = kind.to_ascii_lowercase();
        if !matches!(
            kind.as_str(),
            "sink" | "source" | "sanitizer" | "propagator"
        ) {
            return Err(format!(
                "line {line_no}: unknown fact kind `{kind}` (sink, source, sanitizer, propagator)"
            ));
        }
        let mut family: Option<String> = None;
        let mut call: Option<String> = None;
        let mut package: Option<String> = None;
        let mut class: Option<String> = None;
        let mut args: Vec<usize> = Vec::new();
        for field in parts {
            let Some((key, value)) = field.split_once('=') else {
                return Err(format!(
                    "line {line_no}: expected `key=value`, found `{field}`"
                ));
            };
            let value = value.trim();
            if value.is_empty() {
                return Err(format!("line {line_no}: `{key}` has an empty value"));
            }
            match key.to_ascii_lowercase().as_str() {
                "family" => family = Some(value.to_string()),
                "call" | "pattern" => call = Some(value.to_string()),
                "package" => package = Some(value.to_string()),
                "class" => class = Some(value.to_string()),
                "args" | "slots" => {
                    for slot in value.split(',') {
                        let slot = slot.trim();
                        if slot.is_empty() {
                            continue;
                        }
                        let parsed = slot.parse::<usize>().map_err(|_| {
                            format!("line {line_no}: `{slot}` is not an argument slot")
                        })?;
                        if !args.contains(&parsed) {
                            args.push(parsed);
                        }
                    }
                }
                // A provenance link is documentation for a human reviewer; it
                // is not part of the fact, so it is accepted and dropped.
                "url" | "source-url" => {}
                other => {
                    return Err(format!(
                        "line {line_no}: unknown field `{other}` \
                         (family, call, package, class, args, url)"
                    ))
                }
            }
        }
        let family = family.ok_or_else(|| format!("line {line_no}: missing `family=`"))?;
        let call = call.ok_or_else(|| format!("line {line_no}: missing `call=`"))?;
        let candidate = match kind.as_str() {
            "sink" => Candidate::Sink {
                call,
                package,
                dangerous: args.into_iter().collect(),
                // The role is filled from the justifying family's declared
                // class during extraction: the file states the shape, the
                // family states the class.
                role: "other".to_string(),
                label: None,
                binding_args_safe: false,
            },
            "source" => Candidate::Source {
                pattern: call,
                package,
            },
            "sanitizer" => Candidate::Sanitizer {
                call: call.clone(),
                package,
                // A declarative sanitizer is stated as a transform; a guard
                // form is the family's to declare.
                guard: false,
                classes: class.iter().cloned().collect(),
                family: Some(family.clone()),
            },
            "propagator" => {
                let (call, inline_slots) = match call.split_once(':') {
                    Some((call, slots)) => (call.to_string(), parse_slots(slots)),
                    None => (call, Vec::new()),
                };
                let mut input_args = args;
                for slot in inline_slots {
                    if !input_args.contains(&slot) {
                        input_args.push(slot);
                    }
                }
                Candidate::Propagator {
                    call,
                    input_args,
                    preserves_taint: true,
                }
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown kind `{other}` \
                     (sink, source, sanitizer, propagator)"
                ));
            }
        };
        if matches!(kind.as_str(), "sink" | "sanitizer") && class.is_none() {
            return Err(format!(
                "line {line_no}: `{kind}` needs `class=` so its role/scope can be resolved"
            ));
        }
        out.push(DeclaredFact { family, candidate });
    }
    Ok(out)
}

/// Slots written after the call name (`call=wrap:0,1`); junk is ignored so a
/// typo cannot widen a fact silently.
fn parse_slots(value: &str) -> Vec<usize> {
    value
        .split(',')
        .filter_map(|s| s.trim().parse::<usize>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_comments_blank_lines_and_links() {
        let facts = parse(
            "# framework models\n\n   \n\
             sink family=s call=acme_db.run package=acme-db args=0 class=inj.sql url=https://a/1\n",
        )
        .unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].family, "s");
    }

    #[test]
    fn a_sink_needs_a_class_and_a_family() {
        let err = parse("sink family=s call=acme_db.run args=0\n").unwrap_err();
        assert!(err.contains("needs `class=`"), "{err}");
        let err = parse("source call=x\n").unwrap_err();
        assert!(err.contains("missing `family=`"), "{err}");
    }

    #[test]
    fn a_declared_fact_lowers_to_its_candidate() {
        let facts = parse(
            "source family=s call=acme_web.query_param package=acme-web\n\
             sink family=s call=acme_db.run args=0,1 class=inj.sql\n\
             sanitizer family=s call=clean class=inj.sql\n\
             propagator family=s call=wrap:0\n",
        )
        .unwrap();
        assert_eq!(facts.len(), 4);
        assert!(matches!(
            &facts[0].candidate,
            Candidate::Source { pattern, package }
                if pattern == "acme_web.query_param" && package.as_deref() == Some("acme-web")
        ));
        assert!(matches!(
            &facts[1].candidate,
            Candidate::Sink { dangerous, .. } if dangerous.len() == 2
        ));
        assert!(matches!(
            &facts[2].candidate,
            Candidate::Sanitizer { classes, .. } if classes == &["inj.sql".to_string()]
        ));
        assert!(matches!(
            &facts[3].candidate,
            Candidate::Propagator { input_args, .. } if input_args == &[0usize]
        ));
    }
}
