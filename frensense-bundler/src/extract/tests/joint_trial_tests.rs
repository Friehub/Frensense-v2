// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! The battery's `p8_both` shape: the family needs a sink and a sanitizer
//! at once. Alone, the sanitizer cannot separate (the positive is silent
//! until the sink exists), and the sink cannot either (the negative alerts
//! until the sanitizer cuts it). Judged separately both are rejected; the
//! pair is the only trial that can prove either.

use super::prelude::*;

fn all_ext_tables() -> (TaintConfig, FactTable) {
    let all_extensions: Vec<&str> = frensense_lang::all_specs()
        .flat_map(|s| s.extensions().iter().copied())
        .collect();
    tables_from_exts_with_pack(
        all_extensions,
        crate::format::default_pack().learned_facts.as_slice(),
    )
}

const POS: &str = concat!(
    "import acme\n",
    "def h(request):\n",
    "    q = request.args.get(\"q\")\n",
    "    return acme.run_it(q)\n",
);
const NEG: &str = concat!(
    "import acme\n",
    "from acme import clean_sql\n",
    "def h(request):\n",
    "    q = request.args.get(\"q\")\n",
    "    return acme.run_it(clean_sql(q))\n",
);

fn family() -> (tempfile::TempDir, Vec<Family>) {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("both_positive.py"),
        "# [frensense]\n# cwe: CWE-89\n# class: inj.sql\n".to_string() + POS,
    )
    .unwrap();
    fs::write(dir.path().join("both_negative.py"), NEG).unwrap();
    let families = group_families(dir.path()).unwrap();
    (dir, families)
}

#[test]
fn a_sink_and_a_sanitizer_that_only_separate_together_are_published_together() {
    let (_dir, families) = family();
    let (config, table) = all_ext_tables();
    let (learned, published) = extract_facts_with_tables(&families, &config, &table);

    let has_sink = published.iter().any(|f| {
        matches!(&f.entry,
            LearnedFactEntry::Sink { call, .. }
            | LearnedFactEntry::LanguageSinkSlots { call, .. } if call == "run_it")
    });
    let has_sanitizer = published.iter().any(|f| {
        matches!(&f.entry,
            LearnedFactEntry::Sanitizer { call, .. }
            | LearnedFactEntry::LanguageSanitizer { call, .. } if call == "clean_sql")
    });
    assert!(
        has_sink && has_sanitizer,
        "both facts need the other to separate: {:?}",
        published.iter().map(|f| &f.entry).collect::<Vec<_>>()
    );

    // Held-out behaviour: the published pair separates the twins it was
    // learned from, which neither fact alone would have.
    let mut scanned = table.clone();
    scanned.merge(&learned);
    let pos = vec![("pos.py".to_string(), POS.to_string(), "py".to_string())];
    let neg = vec![("neg.py".to_string(), NEG.to_string(), "py".to_string())];
    assert!(
        alerts(&scan_variant(&pos, &config, &scanned)),
        "the positive must still alert"
    );
    assert!(
        !alerts(&scan_variant(&neg, &config, &scanned)),
        "the negative's sanitizer must now cut the sink"
    );
}

// The replay that motivated this guard: a bind family publishes a policy on
// `run`, which happens to separate the *telnet* family's twins too (the
// policy bans the positive's call). The telnet sink/sanitizer pair was then
// trialed against that accumulated context, "separated", and published as two
// facts that do nothing on their own: `SSHClient` is a receiver, not an
// argument sanitizer, so it never cuts the negative.
//
// The pair must be judged against the family's own baseline tables. Once the
// policy is in the effective context it is not evidence for an unrelated
// sink/sanitizer pair.
const BIND_POS: &str = concat!(
    "# [frensense]\n",
    "# cwe: CWE-1327\n",
    "# class: net.insecure_bind\n",
    "# check-call: run\n",
    "# policy: authored\n",
    "from flask import Flask\n",
    "app = Flask(__name__)\n",
    "\n",
    "def start():\n",
    "    app.run(host=\"0.0.0.0\", port=5000)\n",
);
const BIND_NEG: &str = concat!(
    "from flask import Flask\n",
    "app = Flask(__name__)\n",
    "\n",
    "def start():\n",
    "    app.run(host=\"127.0.0.1\", port=5000)\n",
);
const TELNET_POS: &str = concat!(
    "# [frensense]\n",
    "# cwe: CWE-319\n",
    "# class: net.insecure_protocol\n",
    "# check-call: Telnet\n",
    "# policy: authored\n",
    "# package: telnetlib\n",
    "import telnetlib\n",
    "\n",
    "def connect(host):\n",
    "    return telnetlib.Telnet(host)\n",
);
const TELNET_NEG: &str = concat!(
    "import paramiko\n",
    "\n",
    "def connect(host):\n",
    "    return paramiko.SSHClient().connect(host)\n",
);

#[test]
fn an_earlier_policy_cannot_vouch_for_an_unrelated_sink_and_sanitizer() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("bind_positive.py"), BIND_POS).unwrap();
    fs::write(dir.path().join("bind_negative.py"), BIND_NEG).unwrap();
    fs::write(dir.path().join("telnet_positive.py"), TELNET_POS).unwrap();
    fs::write(dir.path().join("telnet_negative.py"), TELNET_NEG).unwrap();
    let families = group_families(dir.path()).unwrap();
    let (config, table) = all_ext_tables();
    let (_learned, published) = extract_facts_with_tables(&families, &config, &table);

    let entries: Vec<&LearnedFactEntry> = published.iter().map(|f| &f.entry).collect();
    assert!(
        published.iter().any(|f| matches!(
            &f.entry,
            LearnedFactEntry::Policy { rule, .. }
                | LearnedFactEntry::PolicyScoped { rule, .. }
                if rule == "policy_Telnet"
        )),
        "the intended telnet policy must still publish: {entries:?}"
    );
    let passenger = published.iter().any(|f| {
        matches!(
            &f.entry,
            LearnedFactEntry::Sink { call, .. }
                | LearnedFactEntry::LanguageSinkSlots { call, .. }
                | LearnedFactEntry::Sanitizer { call, .. }
                | LearnedFactEntry::LanguageSanitizer { call, .. }
                if call == "Telnet" || call == "SSHClient"
        )
    });
    assert!(
        !passenger,
        "the sink/sanitizer pair does not separate on its own and must not publish: {entries:?}"
    );
}
