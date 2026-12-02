// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The bare sink names the shipped pack still matches by last segment (#242).
//!
//! A bare name is matched against the last segment of *any* call in that
//! language, regardless of receiver, import or package, so it is the pack's
//! largest false-positive surface: `find`, `update`, `send`, `open`, `read`
//! are ordinary methods in unrelated code. This table is a reviewable budget,
//! not a goal: converting a name to `(package, call)` means deleting its line
//! here and adding the scoped fact, and `bare_sink_budget_is_reviewed` fails
//! until the line and the fact move together.
//!
//! Justification per row is the class the name reports, which is why the name
//! is worth keeping bare: the call *is* the sink in that ecosystem, or its
//! last segment is distinctive enough that no unrelated API carries it.
//!
//! C is deliberately the exception: its rows are the execution primitives
//! (`system`, `popen`, `exec*`) whose name is the sink, plus libc/file and
//! `sqlite3_*`/`mysql_*` symbol-family entry points, because C has no import
//! model a package key could describe.

/// Bare sink names the `c` pack still matches by last segment.
pub(crate) const C: &[(&str, &str)] = &[
    ("access", "traversal"),
    ("exec", "command"),
    ("execl", "command"),
    ("execlp", "command"),
    ("execve", "command"),
    ("execvp", "command"),
    ("execvpe", "command"),
    ("fopen", "traversal"),
    ("gets", "buffer_overflow"),
    ("mktemp", "traversal"),
    ("mysql_query", "sql"),
    ("open", "traversal"),
    ("popen", "command"),
    ("printf", "format_string"),
    ("snprintf", "format_string"),
    ("sprintf", "format_string"),
    ("sqlite3_exec", "sql"),
    ("sscanf", "format_string"),
    ("stat", "traversal"),
    ("strcat", "buffer_overflow"),
    ("strcpy", "buffer_overflow"),
    ("system", "command"),
    ("tmpnam", "traversal"),
    ("unlink", "traversal"),
    ("vsprintf", "format_string"),
];

/// Bare sink names the `go` pack still matches by last segment.
pub(crate) const GO: &[(&str, &str)] = &[
    ("Command", "command"),
    ("Create", "traversal"),
    ("Do", "ssrf"),
    ("Exec", "command"),
    ("ExecContext", "sql"),
    ("ExecuteTemplate", "template"),
    ("Get", "ssrf"),
    ("NewRequest", "ssrf"),
    ("Open", "traversal"),
    ("Post", "ssrf"),
    ("Prepare", "sql"),
    ("PrepareContext", "sql"),
    ("Query", "sql"),
    ("QueryContext", "sql"),
    ("QueryRow", "sql"),
    ("ReadFile", "traversal"),
    ("Redirect", "redirect"),
    ("WriteFile", "traversal"),
    ("debug", "log_leak"),
    ("error", "log_leak"),
    ("exec", "command"),
    ("info", "log_leak"),
    ("log", "log_leak"),
    ("prepare", "sql"),
];

/// Bare sink names the `javascript` pack still matches by last segment.
pub(crate) const JAVASCRIPT: &[(&str, &str)] = &[
    ("$", "command"),
    ("DOMParser", "xxe"),
    ("Function", "execution"),
    ("RegExp", "regex"),
    ("access", "traversal"),
    ("aggregate", "nosql"),
    ("append", "header_injection"),
    ("appendFile", "traversal"),
    ("appendFileSync", "traversal"),
    ("buildSchema", "graphql"),
    ("bulkWrite", "nosql"),
    ("bypassSecurityTrustHtml", "xss"),
    ("bypassSecurityTrustResourceUrl", "xss"),
    ("bypassSecurityTrustScript", "xss"),
    ("bypassSecurityTrustStyle", "xss"),
    ("bypassSecurityTrustUrl", "xss"),
    ("chmod", "traversal"),
    ("chown", "traversal"),
    ("cloneDeep", "prototype"),
    ("cookie", "cookie_poisoning"),
    ("copyFile", "traversal"),
    ("copyFileSync", "traversal"),
    ("count", "nosql"),
    ("countDocuments", "nosql"),
    ("createContextualFragment", "xss"),
    ("createReadStream", "traversal"),
    ("createWriteStream", "traversal"),
    ("dangerouslySetInnerHTML", "xss"),
    ("decode", "jwt"),
    ("deepExtend", "prototype"),
    ("deepMerge", "prototype"),
    ("defaults", "prototype"),
    ("del", "nosql"),
    ("distinct", "nosql"),
    ("estimatedDocumentCount", "nosql"),
    ("eval", "execution"),
    ("exec", "command"),
    ("execFile", "command"),
    ("execFileSync", "command"),
    ("execSync", "command"),
    ("execa", "command"),
    ("execaCommand", "command"),
    ("execaCommandSync", "command"),
    ("execute", "sql"),
    ("executeRaw", "sql"),
    ("exists", "toctou"),
    ("existsSync", "toctou"),
    ("extend", "prototype"),
    ("fetch", "ssrf"),
    ("findOneAndDelete", "nosql"),
    ("findOneAndReplace", "nosql"),
    ("findOneAndUpdate", "nosql"),
    ("fopen", "traversal"),
    ("got", "ssrf"),
    ("gql", "graphql"),
    ("graphql", "graphql"),
    ("header", "header_injection"),
    ("hget", "nosql"),
    ("href", "xss"),
    ("hset", "nosql"),
    ("import", "execution"),
    ("innerHTML", "xss"),
    ("insertAdjacentElement", "xss"),
    ("insertAdjacentHTML", "xss"),
    ("lstat", "traversal"),
    ("lstatSync", "traversal"),
    ("makeExecutableSchema", "graphql"),
    ("merge", "prototype"),
    ("mixin", "prototype"),
    ("mkdir", "traversal"),
    ("mkdirSync", "traversal"),
    ("node-fetch", "ssrf"),
    ("none", "sql"),
    ("omit", "prototype"),
    ("one", "sql"),
    ("openSync", "traversal"),
    ("outerHTML", "xss"),
    ("prepare", "sql"),
    ("query", "sql"),
    ("queryRaw", "sql"),
    ("raw", "sql"),
    ("readFile", "traversal"),
    ("readFileSync", "traversal"),
    ("readdir", "traversal"),
    ("readdirSync", "traversal"),
    ("realpath", "traversal"),
    ("realpathSync", "traversal"),
    ("redirect", "redirect"),
    ("remove", "nosql"),
    ("rename", "traversal"),
    ("renameSync", "traversal"),
    ("replaceOne", "nosql"),
    ("require", "execution"),
    ("revalidatePath", "storage"),
    ("rmdir", "traversal"),
    ("rmdirSync", "traversal"),
    ("run", "sql"),
    ("runInNewContext", "execution"),
    ("runInThisContext", "execution"),
    ("setAttribute", "xss"),
    ("setAttributeNS", "xss"),
    ("setHeader", "header_injection"),
    ("setItem", "storage"),
    ("setPrototypeOf", "prototype"),
    ("spawn", "command"),
    ("spawnSync", "command"),
    ("src", "xss"),
    ("srcdoc", "xss"),
    ("stat", "traversal"),
    ("symlink", "traversal"),
    ("type", "content_type"),
    ("unlink", "traversal"),
    ("unserialize", "deserialize"),
    ("unset", "prototype"),
    ("update", "nosql"),
    ("vhtml", "xss"),
    ("write", "xss"),
    ("writeFile", "traversal"),
    ("writeln", "xss"),
];

/// Bare sink names the `python` pack still matches by last segment.
pub(crate) const PYTHON: &[(&str, &str)] = &[
    ("$accumulator", "nosql"),
    ("$exists", "nosql"),
    ("$expr", "nosql"),
    ("$function", "nosql"),
    ("$gt", "nosql"),
    ("$in", "nosql"),
    ("$lt", "nosql"),
    ("$ne", "nosql"),
    ("$nin", "nosql"),
    ("$regex", "nosql"),
    ("$where", "nosql"),
    ("XPath", "xpath"),
    ("compile", "execution"),
    ("debug", "log_leak"),
    ("error", "log_leak"),
    ("eval", "execution"),
    ("exec", "execution"),
    ("execute", "sql"),
    ("executeRaw", "sql"),
    ("executemany", "sql"),
    ("extra", "sql"),
    ("from_string", "template"),
    ("get", "ssrf"),
    ("info", "log_leak"),
    ("log", "log_leak"),
    ("open", "traversal"),
    ("post", "ssrf"),
    ("prepare", "sql"),
    ("query", "sql"),
    ("queryRaw", "sql"),
    ("raw", "sql"),
    ("raw_sql", "sql"),
    ("render", "template"),
    ("request", "ssrf"),
    ("send", "ssrf"),
    ("xpath", "xpath"),
];

/// Bare sink names the `rust` pack still matches by last segment.
pub(crate) const RUST: &[(&str, &str)] = &[
    ("Client::get", "ssrf"),
    ("Collection::find", "nosql"),
    ("Command", "command"),
    ("Command::new", "command"),
    ("Html", "xss"),
    ("arg", "command"),
    ("args", "command"),
    ("bincode::deserialize", "deserialize"),
    ("create", "traversal"),
    ("debug", "log_leak"),
    ("error", "log_leak"),
    ("exec", "command"),
    ("execute", "sql"),
    ("executeRaw", "sql"),
    ("fetch", "sql"),
    ("fetch_all", "sql"),
    ("fetch_one", "sql"),
    ("find_many", "nosql"),
    ("find_one", "nosql"),
    ("from_raw_parts", "buffer_overflow"),
    ("from_utf8_unchecked", "buffer_overflow"),
    ("fs::read", "traversal"),
    ("fs::write", "traversal"),
    ("get", "ssrf"),
    ("info", "log_leak"),
    ("log", "log_leak"),
    ("open", "traversal"),
    ("post", "ssrf"),
    ("prepare", "sql"),
    ("process::Command::new", "command"),
    ("query", "sql"),
    ("queryRaw", "sql"),
    ("query_as", "sql"),
    ("raw_sql", "sql"),
    ("read", "traversal"),
    ("read_to_string", "traversal"),
    ("redirect", "redirect"),
    ("render", "template"),
    ("request", "ssrf"),
    ("reqwest::get", "ssrf"),
    ("send", "ssrf"),
    ("serde_json::from_str", "deserialize"),
    ("serde_json::from_value", "deserialize"),
    ("serde_pickle::from_slice", "deserialize"),
    ("sql_query", "sql"),
    ("std::process::Command::new", "command"),
    ("tokio::process::Command::new", "command"),
    ("transmute", "buffer_overflow"),
    ("transmute_copy", "buffer_overflow"),
    ("ureq::get", "ssrf"),
    ("write", "traversal"),
];

/// Bare sink names the `typescript` pack still matches by last segment.
pub(crate) const TYPESCRIPT: &[(&str, &str)] = &[
    ("$", "command"),
    ("DOMParser", "xxe"),
    ("Function", "execution"),
    ("RegExp", "regex"),
    ("access", "traversal"),
    ("aggregate", "nosql"),
    ("append", "header_injection"),
    ("appendFile", "traversal"),
    ("appendFileSync", "traversal"),
    ("buildSchema", "graphql"),
    ("bulkWrite", "nosql"),
    ("bypassSecurityTrustHtml", "xss"),
    ("bypassSecurityTrustResourceUrl", "xss"),
    ("bypassSecurityTrustScript", "xss"),
    ("bypassSecurityTrustStyle", "xss"),
    ("bypassSecurityTrustUrl", "xss"),
    ("chmod", "traversal"),
    ("chown", "traversal"),
    ("cloneDeep", "prototype"),
    ("cookie", "cookie_poisoning"),
    ("copyFile", "traversal"),
    ("copyFileSync", "traversal"),
    ("count", "nosql"),
    ("countDocuments", "nosql"),
    ("createContextualFragment", "xss"),
    ("createReadStream", "traversal"),
    ("createWriteStream", "traversal"),
    ("dangerouslySetInnerHTML", "xss"),
    ("decode", "jwt"),
    ("deepExtend", "prototype"),
    ("deepMerge", "prototype"),
    ("defaults", "prototype"),
    ("del", "nosql"),
    ("distinct", "nosql"),
    ("estimatedDocumentCount", "nosql"),
    ("eval", "execution"),
    ("exec", "command"),
    ("execFile", "command"),
    ("execFileSync", "command"),
    ("execSync", "command"),
    ("execa", "command"),
    ("execaCommand", "command"),
    ("execaCommandSync", "command"),
    ("execute", "sql"),
    ("executeRaw", "sql"),
    ("exists", "toctou"),
    ("existsSync", "toctou"),
    ("extend", "prototype"),
    ("fetch", "ssrf"),
    ("findOneAndDelete", "nosql"),
    ("findOneAndReplace", "nosql"),
    ("findOneAndUpdate", "nosql"),
    ("fopen", "traversal"),
    ("got", "ssrf"),
    ("gql", "graphql"),
    ("graphql", "graphql"),
    ("header", "header_injection"),
    ("hget", "nosql"),
    ("href", "xss"),
    ("hset", "nosql"),
    ("import", "execution"),
    ("innerHTML", "xss"),
    ("insertAdjacentElement", "xss"),
    ("insertAdjacentHTML", "xss"),
    ("lstat", "traversal"),
    ("lstatSync", "traversal"),
    ("makeExecutableSchema", "graphql"),
    ("merge", "prototype"),
    ("mixin", "prototype"),
    ("mkdir", "traversal"),
    ("mkdirSync", "traversal"),
    ("node-fetch", "ssrf"),
    ("none", "sql"),
    ("omit", "prototype"),
    ("one", "sql"),
    ("openSync", "traversal"),
    ("outerHTML", "xss"),
    ("prepare", "sql"),
    ("query", "sql"),
    ("queryRaw", "sql"),
    ("raw", "sql"),
    ("readFile", "traversal"),
    ("readFileSync", "traversal"),
    ("readdir", "traversal"),
    ("readdirSync", "traversal"),
    ("realpath", "traversal"),
    ("realpathSync", "traversal"),
    ("redirect", "redirect"),
    ("remove", "nosql"),
    ("rename", "traversal"),
    ("renameSync", "traversal"),
    ("replaceOne", "nosql"),
    ("require", "execution"),
    ("revalidatePath", "storage"),
    ("rmdir", "traversal"),
    ("rmdirSync", "traversal"),
    ("run", "sql"),
    ("runInNewContext", "execution"),
    ("runInThisContext", "execution"),
    ("setAttribute", "xss"),
    ("setAttributeNS", "xss"),
    ("setHeader", "header_injection"),
    ("setItem", "storage"),
    ("setPrototypeOf", "prototype"),
    ("spawn", "command"),
    ("spawnSync", "command"),
    ("src", "xss"),
    ("srcdoc", "xss"),
    ("stat", "traversal"),
    ("symlink", "traversal"),
    ("type", "content_type"),
    ("unlink", "traversal"),
    ("unserialize", "deserialize"),
    ("unset", "prototype"),
    ("update", "nosql"),
    ("vhtml", "xss"),
    ("write", "xss"),
    ("writeFile", "traversal"),
    ("writeln", "xss"),
];

/// The budget table for a pack language key, if the language is budgeted.
pub(crate) fn budget_for(language: &str) -> Option<&'static [(&'static str, &'static str)]> {
    match language {
        "c" => Some(C),
        "go" => Some(GO),
        "javascript" => Some(JAVASCRIPT),
        "python" => Some(PYTHON),
        "rust" => Some(RUST),
        "typescript" => Some(TYPESCRIPT),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use frensense_engine::analysis::taint::facts::LearnedFactEntry;

    use super::*;

    /// Every bare sink name in the pack is in the reviewed budget, and the
    /// budget has nothing the pack does not ship.
    ///
    /// Adding a bare name without a reviewer seeing it is the failure mode
    /// this guards: the lists regrew to 132 JS names once already. A new name
    /// fails here until it is added above with the class it reports.
    #[test]
    fn bare_sink_budget_is_reviewed() {
        let mut shipped: std::collections::BTreeMap<String, BTreeSet<String>> = Default::default();
        for entry in crate::default_pack_entries() {
            if let LearnedFactEntry::LanguageSink { language, call, .. } = entry {
                if !call.contains('.') {
                    shipped.entry(language).or_default().insert(call);
                }
            }
        }

        for (language, names) in &shipped {
            let budget = budget_for(language)
                .unwrap_or_else(|| panic!("no bare-name budget for language {language}"));
            let reviewed: BTreeSet<&str> = budget.iter().map(|(name, _)| *name).collect();
            let extra: Vec<&str> = names
                .iter()
                .map(String::as_str)
                .filter(|n| !reviewed.contains(n))
                .collect();
            let stale: Vec<&str> = reviewed
                .iter()
                .copied()
                .filter(|n| !names.iter().any(|s| s == n))
                .collect();
            assert!(
                extra.is_empty() && stale.is_empty(),
                "{language}: bare sink names not in the reviewed budget: {extra:?}; \
                 budget rows the pack no longer ships: {stale:?}\n\
                 update `vocab/bare_sinks.rs` in the same change as the fact"
            );
            assert_eq!(
                names.len(),
                budget.len(),
                "{language}: budget row count disagrees with the shipped pack"
            );
        }

        for language in ["c", "go", "javascript", "python", "rust", "typescript"] {
            assert!(
                shipped.contains_key(language),
                "the pack ships no bare sink names for {language}: the budget is stale"
            );
        }
    }
}
