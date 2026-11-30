use super::*;
use std::path::Path;

#[test]
fn a_call_lead_parses_with_its_provenance() {
    let leads = parse_leads(
            "# ad advisory\n\
             lead call=acme_web.query_param package=acme_web class=inj.sql lang=python url=https://a/1\n\
             pair positive=v.py negative=f.py class=inj.cmd\n",
        )
        .unwrap();
    assert_eq!(leads.len(), 2);
    assert_eq!(leads[0].call, "acme_web.query_param");
    assert_eq!(leads[0].class.as_deref(), Some("inj.sql"));
    assert_eq!(leads[0].language.as_deref(), Some("python"));
    assert_eq!(leads[1].source, LeadSource::Pair);
    assert_eq!(leads[1].positive.as_deref(), Some(Path::new("v.py")));
}

#[test]
fn a_call_without_a_class_is_untested_not_accepted() {
    let leads =
        parse_leads("lead call=acme_web.query_param package=acme_web lang=python\n").unwrap();
    let report = mine(&leads);
    assert_eq!(report.leads[0].verdict, Verdict::Untested);
    assert!(report.leads[0]
        .reason
        .as_deref()
        .unwrap()
        .contains("no `class=`"));
}

#[test]
fn a_synthesized_pair_publishes_a_provisional_sink() {
    let leads =
        parse_leads("lead call=acme_web.query_param package=acme_web class=inj.sql lang=python\n")
            .unwrap();
    let report = mine(&leads);
    let mined = &report.leads[0];
    assert_eq!(
        mined.verdict,
        Verdict::Accepted,
        "the gate must accept the source->call pair: {:?}",
        mined.reason
    );
    assert!(
        mined.facts.iter().any(|f| f.status != "confirmed"),
        "a synthetic pair is one witness, so it ships provisional: {:?}",
        mined.facts
    );
    let txt = accepted_facts_txt(&report);
    let declared = crate::extract::facts_file::parse(&txt).unwrap();
    assert!(
        matches!(
            &declared[0].candidate,
            crate::extract::Candidate::Sink { call, .. } if call == "query_param"
        ),
        "the accepted fact must round-trip as a declaration: {txt}"
    );
}

#[test]
fn a_call_the_pack_already_models_is_not_re_taught() {
    let leads = parse_leads("lead call=os.system class=inj.cmd lang=python\n").unwrap();
    let report = mine(&leads);
    assert_eq!(report.leads[0].verdict, Verdict::AlreadyModelled);
    assert!(report.provisional().is_empty());
}

#[test]
fn a_pair_lead_reads_the_two_files() {
    let dir = tempfile::TempDir::new().unwrap();
    let vuln = dir.path().join("v.py");
    let fixed = dir.path().join("f.py");
    std::fs::write(
            &vuln,
            "# [frensense]\n# cwe: CWE-78\n# class: inj.cmd\nimport os\ndef h(request):\n    os.system('echo ' + request.args.get('q'))\n",
        )
        .unwrap();
    std::fs::write(
        &fixed,
        "import os\ndef h(request):\n    os.system('echo safe')\n",
    )
    .unwrap();
    let lead = Lead {
        source: LeadSource::Pair,
        call: "shell_exec".to_string(),
        package: None,
        class: Some("inj.cmd".to_string()),
        language: None,
        url: None,
        positive: Some(vuln),
        negative: Some(fixed),
    };
    let report = mine(&[lead]);
    assert_eq!(
        report.leads[0].verdict,
        Verdict::AlreadyModelled,
        "a fix-commit twin that already separates proves the pack models it: {:?}",
        report.leads[0].reason
    );
}
