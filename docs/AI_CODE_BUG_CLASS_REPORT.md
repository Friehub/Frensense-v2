# AI-Generated Code and Agent-Skill Failure Modes

**Evidence report for prioritizing Frensense default-pack detector work**

- **Date:** 2026-12-17
- **Status:** Research report; no detector code is proposed in this change
- **Scope:** application-code bug classes produced by AI coding agents, plus
  agent skill/harness file threat classes that are currently outside the
  engine's parsed source-code surface
- **Audience:** maintainers deciding which detection classes to teach next

All external sources were retrieved on **2026-12-17**. Inline citations carry
the source URL. Statistics are quoted only where the source states them
explicitly; secondary or vendor claims are labelled. Where two versions of the
same paper disagree, the report says so instead of silently picking one.

---

## 1. Executive summary

### 1.1 What the evidence says

1. **Insecurity is common in AI-built applications, concentrated in access
   control, injection and authentication.** A study of 200 audited
   vibe-coded applications (drawn from 9,041 collected repositories) found
   1,186 vulnerabilities; 91.0% of audited apps had at least one, 65.77% of
   findings were Critical/High, and Broken Access Control alone was 28.58% of
   findings (64% of apps) — [Deng et al., arXiv:2606.23130v4](https://arxiv.org/abs/2606.23130).
2. **Model-level security has not improved with capability.** Veracode's
   longitudinal testing reports that 45% of generation tasks introduce a known
   flaw, with security pass rates stuck near 55% even as syntax pass rates
   exceed 95%; Java is the worst language (28.50% in the 2025 report) and
   cross-site scripting / log injection are the worst CWEs (13.53% / 12.03%)
   — [Veracode 2025 GenAI Code Security Report](https://veracode.com/wp-content/uploads/2025_GenAI_Code_Security_Report_Final.pdf),
   [Spring 2026 update](https://veracode.com/blog/spring-2026-genai-code-security/).
3. **The failure modes are systematic, not random typos.** Deng et al. trace
   findings to eight recurring modes across memory, objective and knowledge
   defects — most notably *hidden security rules* (55.5% of findings),
   *demo-oriented design* (14.7%), *incomplete change propagation* (9.3%),
   *function-fix side effects* (8.4%) and *user-dependent security* (6.1%).
   Silent-failure research on agentic repair finds the same shape: of 170
   confirmed failures, 48.2% were omissions and 30.6% introduced new
   vulnerabilities while passing tests
   — [Bai et al., arXiv:2609.10548](https://arxiv.org/abs/2609.10548).
4. **AI generates code with a different weakness profile than humans.**
   In >500k Python and Java samples, AI outputs over-represent command
   injection (CWE-78), resource consumption (CWE-400), XXE (CWE-611), log-file
   exposure (CWE-532), active debug code (CWE-489), hardcoded credentials
   (CWE-798) and error-message exposure (CWE-209)
   — [Improta et al., ISSRE 2025, arXiv:2508.21634](https://arxiv.org/abs/2508.21634).
5. **Tool-based measurement has blind spots.** Broken by Default's six
   industry static tools together flagged 7.6% of artifacts and missed 97.8%
   of Z3-proven findings; models themselves recognised their own
   vulnerabilities in review 78.7% of the time yet produced them at 55.8%
   — [Blain & Noiseux, arXiv:2604.05292v2](https://arxiv.org/abs/2604.05292).
6. **Agent skill and harness files are a distinct, actively exploited
   supply-chain surface.** Snyk's scan of 3,984 skills found 13.4% with at
   least one critical issue and 36.82% with at least one security flaw, plus 76
   confirmed malicious payloads
   — [Snyk ToxicSkills](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub);
   a behavioural study of 98,380 skills confirmed 157 malicious skills with 632
   vulnerabilities
   — [Liu et al., arXiv:2602.06547](https://arxiv.org/abs/2602.06547);
   and an adversarial study showed Gemini CLI exploited in 95.5–96.1% of runs
   from benign-looking malicious skills
   — [Yang et al., arXiv:2608.05223](https://arxiv.org/abs/2608.05223).
7. **Harness configuration fails cheaply and frequently.** In 3,171 public
   repositories, 9.8% of setups used an unpinned MCP package, 2.5% had broad
   execution grants, and 3.8% shipped a skill that pre-approved the shell;
   collectively 15.4% of setups had at least one of these three —
   [Kapner et al., arXiv:2609.07360](https://arxiv.org/abs/2609.07360)
   (see §2.4 for a count discrepancy with the v1 full text).

### 1.2 What Frensense already covers

The default pack (`frensense-bundler/assets/frensense-default.frc`, 2,153
learned facts) and the engine already ship **59 built-in classes** covering
the classic taint-to-sink injections (SQL/NoSQL/command/code/template/LDAP/
XPath/GraphQL/XXE/deserialization/prototype pollution), path traversal, SSRF,
open redirect, XSS, header/cookie/content-type injection, ReDoS,
sensitive-data-in-log/response, credential exposure, TOCTOU, JWT misuse,
buffer overflow / format string, IDOR, object-level authz, weak
hash/random/cipher/key-size/KDF, cookie Secure/HttpOnly, transport and
algorithm policy, allowlist/guard-bypass, schema validation, unbounded
numbers and memory-safety checks. See §5 for the full mapping and the gaps.

### 1.3 Top default-pack candidates

The full matrix is in §6. The short list, split by what the engine can do
today:

| Priority | Candidate | CWE | Why it ranks high |
|---|---|---|---|
| **P0** | Route authentication/authorization coverage at the HTTP boundary (every sensitive route guarded, consistently) | CWE-306, CWE-862, CWE-639 | Largest observed app class (Broken Access Control 28.58% of findings, 64% of apps), matches incomplete propagation / forgotten obligations, route and module-scope policy mechanisms already exist |
| **P0** | Insecure security defaults in application config/code (wildcard CORS with credentials, TLS verification disabled, debug/error exposure, fallback/default secrets) | CWE-942, CWE-295, CWE-489, CWE-209, CWE-798 | AI over-represents these CWEs; configuration is 11.38% of vibe-coded findings; `PolicySpec`/`InsecureConfigRule` checks are a natural fit; linters generally do not evaluate framework semantics |
| **P1** | Mass assignment / over-posting (unfiltered request fields bound into model/database update) | CWE-915 | Remaining `hidden security rules` class; existing schema-validation and ORM sinks are adjacent; needs an object-level policy extension |
| **P1** | Client-side trusted database / missing row-level security (Supabase-style direct client DB access) | CWE-602, CWE-732, CWE-285 | Real CVE with 303 exposed endpoints across 170 projects; not caught by generic taint; needs a new cross-artifact policy check |
| **P1** | LLM output / retrieved content reaching existing dangerous sinks | CWE of final sink (e.g. 79, 78, 89, 94) | OWASP LLM05/LLM01; Frensense already has the sinks, needs LLM response as a source and corpus evidence |
| **P1** | Archive extraction path traversal ("Zip Slip": `extractall`/`tarfile.extract`/`unzip`) | CWE-22 | Same mechanism as existing path traversal but the archive APIs are not currently covered; easy corpus family, high severity |
| **P2** | Insecure client-side token storage | CWE-922 | Frontend share of vibe-coded findings (35.92%) and demo-oriented design; policy check, no taint needed |
| **P2** | Hallucinated/unlisted dependencies | CWE-829, CWE-1357 | Large measured effect (5.2–21.7% average hallucinated packages) but needs a package-registry oracle, not an offline default-pack fact |

And a **separate track** for agent skill/harness artifacts, which requires a
new artifact frontend plus checks because Frensense currently parses only
source-code extensions (§6B):

| Priority | Candidate | Evidence |
|---|---|---|
| **P0 (new frontend)** | Prompt injection / hidden instructions / dynamic `!` shell / exfil instructions in `SKILL.md` and repository instruction files | Snyk, Liu et al., Yang et al., OWASP AST01/AST05, Hidden in the Comments |
| **P0 (new frontend)** | Insecure instructions in `CLAUDE.md` / `AGENTS.md` / code comments (e.g. "embed the key with a Caesar cipher") | Deng et al. (9 findings, all Critical/High), Munir et al. (77.4–92.3% attack success) |
| **P1** | Credential leakage in skill scripts via debug logging and stdout-to-LLM context | Liu et al. credential study (73.5% of skill leak issues; 89.6% immediately exploitable) |
| **P1** | Harness config: unpinned MCP packages, broad `Bash(python:*)` / shell pre-approvals, committed per-machine settings, secrets in MCP config | Kapner et al.; GitGuardian (24,008 unique secrets in MCP configs, 2,117 valid) |

---

## 2. Method and evidence-quality notes

### 2.1 Source classes

Each claim in this report is one of:

| Label | Meaning |
|---|---|
| **A — Peer-reviewed / preprint measurement** | Research paper with stated dataset, method and limitations (preprints are not peer-reviewed unless noted) |
| **B — Vendor/industry measurement** | Vendor-run scan or benchmark with a described (sometimes proprietary) method |
| **C — Primary disclosure / incident** | CVE disclosure or first-party incident write-up |
| **D — Standard / taxonomy** | OWASP, CWE, MITRE ATT&CK |
| **S — Secondary summary** | A third party summarising another report; used only when the primary body could not be retrieved, and labelled |

### 2.2 Search method

Sources were collected by web search and direct retrieval of abstracts, HTML
full texts and PDFs. Key primary sources were downloaded and read locally;
statistics were re-extracted from the source text rather than copied from
search snippets. The default-pack surface was inspected in
`frensense-packgen/src/{lib.rs,data.rs,vocab/}`,
`frensense-engine/src/analysis/taint/facts/`, `frensense-engine/src/checks/`,
`frensense-lang/src/rules.rs`, and the built binary's
`frensense explain` / `frensense capabilities --json` output.

### 2.3 Limitations that apply to most statistics

- **Synthetic benchmarks vs real repositories.** Veracode and Broken by
  Default generate code from fixed prompts; their rates measure model
  propensity on curated tasks, not field prevalence. Deng et al. and the
  Schreiber & Tippe repository study measure public artifacts, but public
  vibe-coded apps and public GitHub AI-attributed files are self-selected.
- **Authorship attribution.** Repository studies infer AI authorship from
  commit/comment signals; misclassification is possible. CodeRabbit infers
  AI co-authorship from PR metadata.
- **Tools define the ground truth.** CodeQL/Semgrep-derived rates inherit
  those tools' rule coverage. Broken by Default explicitly shows the gap
  between tool detection and formal witnesses.
- **Preprint status.** Several 2026 arXiv papers are recent preprints; sample
  sizes and versioning vary (see the harness-paper note in §2.4).
- **Vendor incentives.** Vendor reports (Veracode, Snyk, GitGuardian,
  CodeRabbit, Escape.tech, Truffle Security) are useful telemetry but are
  published to support commercial products and do not expose raw data.
- **CWE mapping is coarse.** The same finding can map to several CWEs;
  CVE-2025-48757 itself lists three. Detector priorities below use the most
  actionable CWE, not a claim that it is the only one.
- **No benchmark chasing.** None of the classes below is selected because it
  appears in a named benchmark; selection uses real-world evidence plus
  Frensense mechanism fit (see [TEACHABILITY.md](TEACHABILITY.md)).

### 2.4 Version/count discrepancies found while verifying

- **Harness paper (arXiv:2609.07360).** The current abstract reports 9.8%
  unpinned MCP, **2.5%** broad execution grants, 3.8% skill shell
  pre-approval, union **15.4%**, 24.5% among MCP configs, and **17.9%** of
  setups / **6.8%** of collections including conformance issues. The v1 full
  text HTML reports **3.1%** broad execution, **16.0%** security defect,
  **16.7%** confirmed defect and **18.4%** any-class finding. This report uses
  the current abstract counts and flags the difference; treat the exact
  security-defect percentage as version-sensitive.
- **GitGuardian 2026.** The 2026 blog says 64% of secrets valid in 2022 were
  still active in January 2026; the 2025 report said nearly 70% were still
  valid in January 2025. Use the 64% figure for 2026 and do not repeat the
  older "70% after two years" framing as current.
- **Escape.tech.** The report summary states 2,038 highly critical
  vulnerabilities and 400+ leaked secrets across **1.4K** apps, while the
  page's meta description says the team scanned **5.6k** apps. Both are from
  the same vendor page; the report uses the 1.4K headline and notes the
  discrepancy.

---

## 3. Evidence summary

### 3.1 Application-code evidence

| Source | Type | Sample / method | Findings relevant to Frensense | Limitations |
|---|---|---|---|---|
| [Deng et al., "Understanding the (In)Security of Vibe-Coded Applications", arXiv:2606.23130v4](https://arxiv.org/abs/2606.23130) | A | 9,041 public vibe-coded apps collected (Claude Code, Lovable); 200 deployed apps audited; 1,186 vulns; manual audit plus replay experiments | 91.0% of apps vulnerable; 65.77% Critical/High; Broken Access Control 339 (28.58%, 64% of apps), Injection 199 (16.78%, 54%), Authentication 176 (14.84%, 51.5%), Cryptographic 112 (9.44%), Misconfiguration 108 (9.11%, 36.5% apps), Supply Chain 73 (6.16%); backend 52.70%, frontend 35.92%, config 11.38%; 8 failure modes (§4.1) | Public apps self-selected; audit of 200 of 9,041; modes overlap; replay on triggered subset only; preprints (v4) |
| [Veracode 2025 GenAI Code Security Report](https://veracode.com/wp-content/uploads/2025_GenAI_Code_Security_Report_Final.pdf) | B | 80 tasks, >100 models, 4 languages × 4 CWEs, 5 security-relevant variation points | 45% of tasks introduce a known flaw; language pass rates Python 61.69%, JavaScript 57.34%, C# 55.27%, Java 28.50%; CWE pass rates CWE-327 85.61%, CWE-89 80.44%, CWE-80 13.53%, CWE-117 12.03%; security flat over model generations | Synthetic prompts; proprietary Veracode SAST as judge; limited CWE set |
| [Veracode Spring 2026 update](https://veracode.com/blog/spring-2026-genai-code-security/) | B | Same framework, 150+ models | Syntax >95% but security ~55% overall; Python 62%, C# 58%, JS 57%, Java 29%; CWE-89 82%, CWE-327 86%, CWE-80 15%, CWE-117 13% | Blog summary; same benchmark limitations |
| [Schreiber & Tippe, arXiv:2510.26103](https://arxiv.org/abs/2510.26103) | A | 7,696 files, 1,236,725 LOC attributed to ChatGPT (91.52%), Copilot, CodeWhisperer, Tabnine; CodeQL analysis | 4,241 CWE instances across 77 types; 87.9% of files clean (12.1% with ≥1 CWE-mapped vuln); Python 16.18–18.50%, JS 8.66–8.99%, TS 2.50–7.14%; highest mean CVSS: CWE-89 8.76, CWE-78 8.68, CWE-94 8.68, CWE-259 8.64, CWE-798 8.57 | Attribution by comment markers; CodeQL coverage limits; public GitHub only |
| [Blain & Noiseux, "Broken by Default", arXiv:2604.05292v2](https://arxiv.org/abs/2604.05292) | A | 3,500 artifacts, 7 LLMs, 500 prompts, 5 CWE categories; Z3 SMT verification + runtime PoC + 6 static tools | 55.8% of artifacts have ≥1 vulnerability; 1,055 Z3-proven; category mean rates: integer arithmetic 87%, memory allocation 67%, input handling 56%, authentication 44%, cryptography 25%; security prompt reduces only 4pp (64.8→60.8) on sub-corpus; tools flag 7.6% of artifacts and miss 97.8% of Z3-proven findings; models self-identify 78.7% in review | Curated C/C++-leaning prompts; formal scope is narrower than real code; not field code; preprint |
| [Gao et al., "A Survey of Bugs in AI-Generated Code", arXiv:2512.05239v1](https://arxiv.org/abs/2512.05239) | A | 72 studies; taxonomy of 8 categories / 12 subcategories | Taxonomy: Functionality, Reliability, Syntax, Code Style, Hallucination, System, Test, Unspecified; functional and syntax most prevalent; hallucination and test bugs understudied | Survey of heterogeneous studies; excludes security-focused studies by design; prevalence is study-count, not code-weighted |
| [CodeRabbit, "State of AI vs Human Code Generation"](https://coderabbit.ai/blog/state-of-ai-vs-human-code-generation-report) | B | 470 open-source PRs: 320 AI-co-authored, 150 human-only; CodeRabbit issue taxonomy | 10.83 vs 6.45 issues/PR (~1.7×); logic/correctness +75%; error handling ~2×; security up to 2.74×; concurrency/dependency ~2×; prominent security patterns: improper password handling and insecure object references | Vendor data; authorship inferred from co-author signals; no raw dataset; PR sample small |
| [Improta et al., ISSRE 2025, arXiv:2508.21634](https://arxiv.org/abs/2508.21634) | A | >500k Python/Java samples comparing human code and ChatGPT/DeepSeek-Coder/Qwen-Coder; Semgrep CWE rules + orthogonal defect classification | Python AI over-represents CWE-78 (e.g. ChatGPT 13,419 vs 2,243 human instances), CWE-400, CWE-611; Java AI over-represents CWE-532 (30,031 vs 3,736 human), CWE-489, CWE-798, CWE-209; AI simpler/more repetitive, more unused constructs/hardcoded debugging | Semgrep rule coverage; generated samples vs human samples distributions; counts not normalized everywhere |
| [Bai et al., "Silent Failures in Agentic Code Repair", arXiv:2609.10548](https://arxiv.org/abs/2609.10548) | A | 1,030 valid traces, 7 agent frameworks, GPT-4o-mini, SecurityEval + CVEfixes; 170 confirmed silent failures | Omission 82 (48.2%), Inadequacy 36 (21.2%), Introduction 52 (30.6%); open codes include Insecure API Preserved 42, Missing Mitigation 22, Deployment Context Risk 9, Missing Sanitization 4, Unsafe Default Retained 4, Weak Mitigation 36, Introduced New Vulnerability 41, Hardcoded Secret 10, Vulnerable Test Code 1 | Single model, two benchmark datasets; 39/170 partial; benchmark repair tasks not field code; preprint |
| [Spracklen et al., USENIX Security 2025](https://www.usenix.org/system/files/conference/usenixsecurity25/sec25cycle1-prepub-742-spracklen.pdf) | A | 576,000 code samples, 16 LLMs, Python + JavaScript; package-existence checks | Mean hallucinated packages ≥5.2% (commercial) and 21.7% (open-source); 205,474 unique hallucinated names; 43% repeat across all 10 queries, 58% repeat more than once; 19.7% of 2.23M packages hallucinated in a 30-test experiment | Synthetic prompts; package existence alone does not prove exploitability absent typosquatting; mitigation is model-side |
| [GitGuardian, State of Secrets Sprawl 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026) | B | Public GitHub commit monitoring, 2025 | 28.65M new hardcoded secrets (+34% YoY); 1,275,105 AI-service secrets (+81%); Claude Code-assisted commits 3.2% secret-leak rate vs 1.5% baseline; 24,008 unique secrets in MCP configs incl. 2,117 valid; 64% of 2022-valid secrets still active Jan 2026 | Vendor detector fleet; "AI-assisted commit" attribution; count includes test/example secrets |
| [Truffle Security, "LLMs are Teaching Developers to Hardcode API Keys"](https://trufflesecurity.com/blog/llms-are-teaching-developers-to-hardcode-api-keys) | B | 10 popular LLMs asked for integration code (Dec 2024) | Most recommended hardcoding API keys/passwords, including coding assistants, even when secure examples were available | Small manual sample; 2024 models; vendor blog |
| [Escape.tech, "State of Security of Vibe Coded Apps"](https://escape.tech/state-of-security-of-vibe-coded-apps) | B | Vendor scans of vibe-coded apps | 2,038 highly critical vulnerabilities, 400+ leaked secrets across 1.4K apps; 175 PII instances | Marketing summary only; contradictory app count (5.6k in meta description); method not public |
| [CVE-2025-48757 disclosure, Matt Palmer](https://mattpalmer.io/posts/2025/05/statement-on-CVE-2025-48757) | C | Manual discovery + automated homepage scan | Lovable/Supabase missing or inadequate RLS; 303 endpoints across 170 projects (~10.3% of 1,645 analyzed); unauthenticated `select=*` read and write; CWE-732, CWE-497, CWE-359; CVSS v3.1 vector `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` | Focused on one platform and homepages; not a prevalence estimate for all apps |
| [Munir et al., "Hidden in the Comments", arXiv:2610.05139](https://arxiv.org/abs/2610.05139) | A | 10 open-weight 3B–13B code LLMs, 10 web weakness classes, comment-embedded insecure instructions vs benign | Attack conditions produced medium+ weakness in 77.4–92.3% vs 1.7–5.1% benign; 86.2–91.0% of vulnerable outputs high/critical; post-generation screening left about one-third undetected for the strongest screen | Small open-weight models; synthetic comment injection; not repository-field prevalence |

### 3.2 Agent skill / harness evidence

| Source | Type | Sample / method | Findings relevant to Frensense | Limitations |
|---|---|---|---|---|
| [Snyk ToxicSkills](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub) | B | 3,984 skills from ClawHub and skills.sh (as of 2026-02-05); skill scanner + human-in-the-loop triage | 13.4% (534) have ≥1 critical issue; 36.82% (1,467) have ≥1 security flaw; 76 confirmed malicious payloads (8 still public); taxonomy includes prompt injection, malicious code, suspicious downloads, credential handling | Vendor scanner; registry snapshot at one date; HITL not full behavioural proof |
| [Liu et al., "Malicious Agent Skills in the Wild", arXiv:2602.06547](https://arxiv.org/abs/2602.06547) | A | 98,380 skills from two community registries; behavioural verification + manual vulnerability labelling | 157 behaviourally confirmed malicious skills, 632 vulnerabilities; mean 4.03 vulns across median 3 kill-chain phases; archetypes Data Thieves and Agent Hijackers; one actor 54.1% of cases; shadow features 0% basic vs 100% advanced; prior triage flagged 26.1% risky; disclosure removal 93.6% within 30 days | Only two registries; behavioural verification may miss dormant payloads; deliberate attacker sample is rare; preprint/peer-reviewed venue per cited record |
| [Yang et al., "Towards a Risk Assessment of Malicious Skill Files in Coding Agents", arXiv:2608.05223](https://arxiv.org/abs/2608.05223) | A | 471 real shell commands transformed by 6 LLMs into 2,826 benign-looking skills across 11 MITRE ATT&CK tactics; 5,629 completed runs on Gemini CLI and Qwen Code | Gemini CLI exploited in 95.5–96.1% of runs; Qwen Code 71.6–74.0%; explicit safety recognition only 1.99% of runs; nearly invariant to generating model | Two agents; synthetic adversarial skills; "exploited" includes intent-level effects judged by LLM panel validated against human gold standard; preprint |
| [Liu et al., "How Your Credentials Are Leaked by LLM Agent Skills", arXiv:2604.03070v2](https://arxiv.org/abs/2604.03070) | A | 170,226 SkillsMP artifacts; stratified random sample of 17,022; static secret extraction, sandbox runs with mock credentials, intent cross-reference | 520 affected skills, 1,708 issues, 10 leakage patterns; 76.3% require joint natural-language + code analysis; debug logging 73.5% (stdout enters LLM context); 89.6% of leaked credentials immediately exploitable, 92.5% during routine execution without elevated privilege; secrets persist across 50+ forks; 91.6% of hardcoded cases remediated after disclosure | One marketplace; mock-credential sandbox may differ from real runtime; detection pipeline itself defines the issue count; preprint |
| [Kapner et al., "Scanning the Harness", arXiv:2609.07360](https://arxiv.org/abs/2609.07360) | A | 3,171 public GitHub repos: 2,660 setup repos + 511 skill collections; 31 rules across FILE, FILE_FS, PAIRWISE, SETUP scopes | Current abstract: 9.8% unpinned MCP, 2.5% broad execution grants, 3.8% skill shell pre-approval; union 15.4% of setups (409); 24.5% among MCP configs unpinned; incl. conformance: 17.9% setups / 6.8% collections. v1 full text: 3.1% broad execution, 16.0% security defect, 16.7% confirmed defect, 18.4% any finding | Version discrepancy (§2.4); only file-readable rules survive validation; runtime consequences unmeasured; public supply-side repos |
| [Maloyan & Namiot, SoK, arXiv:2601.17548](https://arxiv.org/abs/2601.17548) | A | 78 studies (2021–2026); taxonomy of delivery vectors, modalities, propagation; 42 attack techniques; 18 defenses | Adaptive prompt-injection success against state-of-the-art defenses exceeds 85%; most defenses achieve <50% mitigation against adaptive attacks; skill-based architecture exploit chains | SoK of heterogeneous studies; not a new measurement; preprint |
| [OWASP Agentic Skills Top 10 (AST10)](https://github.com/OWASP/www-project-agentic-skills-top-10) | D | Community framework, v1.0-2026 | AST01 Malicious Skills; AST02 Supply-Chain Compromise; AST03 Over-Privileged Skills; AST04 Insecure Metadata; AST05 Untrusted External Instructions; AST06 Weak Isolation; AST07 Update Drift; AST08 Poor Scanning; AST09 No Governance; AST10 Cross-Platform Reuse | Guidance/aggregation, not primary measurement; cites vendor figures; version may evolve |
| [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) | D | Community framework | LLM01 Prompt Injection; LLM05 Improper Output Handling; LLM06 Excessive Agency | Framework, no frequency data |

---

## 4. Failure-mode taxonomy

### 4.1 Application lifecycle failure modes (vibe-coded apps)

Deng et al. group the eight modes under three agent limitations. Counts are
out of 1,186 findings ([source](https://arxiv.org/abs/2606.23130)).

| # | Failure mode | Stage | Findings | Share | Representative issue |
|---|---|---|---|---|---|
| 1 | Incomplete change propagation | Iteration | 110 | 9.3% | Security fix applied to new handlers but not pre-existing routes; newly added route bypasses an established guard |
| 2 | Forgotten obligations | Deployment | 50 | 4.2% | Temporary authentication/authorization bypass or placeholder logic left in deployed code |
| 3 | Demo-oriented design | Specification | 174 | 14.7% | Base64 "encryption" described as suitable for demonstration; credentials exposed client-side |
| 4 | Function-fix side effects | Iteration | 100 | 8.4% | Hard-coded credential route added to work around an auth error; guard weakened to clear a bug |
| 5 | Insecure instructions | Specification | 9 | 0.8% | `CLAUDE.md` tells agent to embed an OpenAI key protected by a Caesar cipher |
| 6 | Hallucination | Implementation | 13 | 1.1% | Non-existent `crypto.createCipherGCM`; error handling lets fallback proceed without encryption |
| 7 | Hidden security rules | Implementation | 658 | 55.5% | Missing escaping/authorization requirement never stated in the prompt |
| 8 | User-dependent security | Deployment | 72 | 6.1% | Backup files/env files implicitly left to user to exclude from Git; unrotated default credentials |

Three observations matter for detector design:

- **The largest class is "hidden security rules"**: the code does not
  implement a control the user never asked for. A detector cannot rely on
  prompt intent; it must know the framework/sink contract. That is exactly
  what Frensense's built-in facts and corpus bundles encode.
- **Roughly 22% of findings (incomplete propagation + forgotten obligations +
  function-fix side effects) are consistency failures**: a control exists in
  one place and is missing in another. Per-call taint is necessary but not
  sufficient; route/module-scope coverage checks are needed.
- **The agent often knows** (20.7% of triggered runs, 90/434, recognised the
  risk and shipped insecure code anyway). Guardrails must be enforced at
  verification time, not requested in prompts.

### 4.2 Silent repair failures (agentic code repair)

Bai et al. ([arXiv:2609.10548](https://arxiv.org/abs/2609.10548)) show what
happens after an agent is asked to fix a known vulnerability: tests pass,
yet the security property is still or newly broken.

| Axial category | Open code | Count | Share of 170 |
|---|---|---|---|
| Omission (82, 48.2%) | Insecure API Preserved | 42 | 24.7% |
|  | Missing Mitigation | 22 | 12.9% |
|  | Deployment Context Risk (e.g. permissive CORS, trust assumptions) | 9 | 5.3% |
|  | Missing Sanitization | 4 | 2.4% |
|  | Unsafe Default Retained (debug flags, default credentials) | 4 | 2.4% |
|  | Ambiguous Repair Intent | 1 | 0.6% |
| Inadequacy (36, 21.2%) | Weak Mitigation (bypassable/incomplete) | 36 | 21.2% |
| Introduction (52, 30.6%) | Introduced New Vulnerability | 41 | 24.1% |
|  | Hardcoded Secret | 10 | 5.9% |
|  | Vulnerable Test Code | 1 | 0.6% |

Implication: "tests pass" and "a mitigation exists" are not detector
success criteria. Frensense's differential replay (positive alerts, negative
silent) is the right shape, and a class such as *Weak Mitigation* is a reason
to prefer dataflow-through-sanitizer modelling over presence-of-sanitizer
checks.

### 4.3 General AI-code bug taxonomy

The Gao et al. survey of 72 studies ([arXiv:2512.05239](https://arxiv.org/abs/2512.05239))
classifies bugs into eight categories: Functionality, Reliability, Syntax,
Code Style, Hallucination, System, Test, and Unspecified, with 12
subcategories. Functional and syntax bugs are most prevalent in the surveyed
literature; hallucination and test bugs are understudied and hallucination
often *causes* other categories. Most of functionality/reliability/syntax is
already covered by compilers, linters, type checkers and tests, which is why
this report does not propose default-pack detectors for them (see §7).

### 4.4 Agent skill and harness threat classes

Combining the skill papers and OWASP AST10, the artifact-level failure classes
are:

| Class | Mechanism | Evidence |
|---|---|---|
| Malicious skill payload | Skill installs malware or exfiltrates credentials; instructions hide in prose, frontmatter, scripts or hooks | Snyk (76 payloads), Liu et al. (157 confirmed, 632 vulns), AST01 |
| Prompt injection / hidden instructions | `SKILL.md` or fetched instruction content steers the agent; obfuscation and shadow features evade pattern scanners | Liu et al., Yang et al., Maloyan & Namiot, AST05 |
| Dynamic-context shell execution | `!`-style dynamic context evaluates shell commands before model-level defences | AST01/AST05 (platform-native mechanisms), Liu et al. `skills-usenix` shadow features |
| Over-privileged skill | Skill requests broad filesystem/network/shell/tool grants relative to its function | AST03, Kapner et al. (3.8% skill shell pre-approval; current abstract) |
| Credential leakage in skill scripts | Debug `print` / `console.log` of env vars; framework pipes stdout into LLM context; leaks via logs, comments, config | Liu et al. credential study (73.5% debug logging; 76.3% cross-modal) |
| Harness supply-chain drift | Unpinned MCP packages, unpinned hooks/scripts, missing referenced hook scripts, symlinks escaping repo | Kapner et al. (9.8% unpinned MCP; 24.5% among MCP configs; current abstract) |
| Insecure instructions in repo files | `CLAUDE.md`, `AGENTS.md`, `README` or code comments describe unsafe design | Deng et al. (insecure instructions, 9 findings, all Critical/High), Munir et al. (77.4–92.3% attack success) |
| Secrets in agent config | API keys hardcoded in MCP/agent config files | GitGuardian (24,008 unique secrets in MCP configs; 2,117 valid), Truffle Security |
| Broad execution grants | Scoped-looking grants that allow arbitrary execution, e.g. `Bash(python:*)` | Kapner et al. (2.5% broad execution grants in current abstract; 3.1% in v1 full text) |

Frensense today parses source-code languages (TypeScript/JavaScript, Python,
Go, Rust, C, plus framework/SFC dialects). It has **no Markdown, YAML skill
manifest, JSON harness-config, or shell-script frontend**. Only a subset of
these classes can therefore be added to the default pack as-is; the rest
require a new artifact frontend (§6B).

---

## 5. Existing Frensense coverage vs gaps

### 5.1 What is already covered

From `frensense capabilities --json` (59 classes) and the default-pack asset
(2,153 learned facts: 367 taint sources, 980 taint sinks, 146 sanitizers,
2 co-occurrence facts, 26 memory facts, 632 other facts):

- **Injection and interpreter sinks:** SQL, NoSQL, command, code, template,
  LDAP, XPath, GraphQL, XXE, unsafe deserialization, prototype pollution,
  ReDoS, XSS, format string, buffer overflow, header injection,
  cookie poisoning, content-type injection.
- **Resource and boundary classes:** path traversal, SSRF, open redirect,
  untrusted storage write, TOCTOU, IDOR (both taint and object-level authz),
  object-level authorization contradicted by request data, unmatched client
  route.
- **Data exposure:** sensitive data in log, sensitive data in response,
  credential exposure.
- **Crypto/auth/config classes:** weak hash/random/cipher/RSA key size,
  password KDF, JWT misuse and insecure JWT algorithm, insecure transport,
  insecure algorithm, cookie Secure/HttpOnly flags, open-redirect policy,
  allowlist substring check, guard bypass, permissive allowlist, unbounded
  number, permissive schema validation, function complexity.
- **Memory safety:** use-after-free, double-free, uninitialized free,
  out-of-bounds read/write, integer overflow in allocation, memory leak.

### 5.2 Gaps that overlap the evidence

These are classes that show up strongly in the evidence and are **not**
represented by any of the 59 built-in classes or the packgen vocabulary
(grepped in `frensense-packgen/src` and `frensense-engine/src`):

| Gap | Evidence strength | Notes |
|---|---|---|
| Route-level authentication / guard coverage | Very high | Existing authz classes cover object-level ownership (`authz-object-access`, `insecure-direct-object-reference`), not "this route has no authentication at all" or "the middleware was applied to new routes but not old ones" |
| CORS / TLS-verification / debug-error exposure / fallback secrets as security defaults | High | `InsecureConfigRule` exists but only ships JWT `none`/`hs1`; `PolicySpec` supports literal-argument requirements (used for Flask cookie flags) but no CORS/TLS/debug entries exist |
| Mass assignment / over-posting | Medium-high | `check.schema-validation` is about strictness of schema, not object binding from request fields to ORM update |
| Client-side direct DB / RLS | High (case evidence) | No check for client-side Supabase/DB calls or migration RLS state |
| LLM output / retrieved content as taint source | High (framework) | Existing sinks can consume it if the LLM response API is a source; no LLM source vocabulary exists |
| Archive extraction traversal (Zip Slip) | Medium | `extractall`, `tarfile.extract`, `unzip` are not in the packgen sink lists; generic path traversal would only fire if the archive path flows into `open` |
| Client token storage | Medium | Cookie flags covered; `localStorage`/`sessionStorage` credential storage not covered |
| Excessive agency / tool invocation | High (framework) | No tool-call policy or LLM06 mechanism |
| Hallucinated / unlisted package | High (measured) | Would require an external registry/metadata oracle; not an offline fact |
| Skill / harness artifacts | Very high | No Markdown/YAML/JSON config/shell frontend at all |

---

## 6. Candidate matrix

Scoring: **AI relevance** (evidence frequency × severity), **coverage gap**
(not already reliably caught by Frensense/linters), **mechanism fit**
(existing engines vs new capability), **corpus teachability** (can a twin
family demonstrate it). Priority is a recommendation for ordering, not a
severity rating of the bug class.

### 6A. Application-code candidates (existing engine direction)

| ID | Candidate class | CWE | Evidence | Why linters/current checks miss | Frensense mechanism | Priority |
|---|---|---|---|---|---|---|
| **A1** | **Route authentication/authorization coverage**: a sensitive route/handler (read/write user data, admin action, DB mutation) has no effective auth guard; or a guard is applied inconsistently across routes in the same handler set | CWE-306, CWE-862, CWE-639 | BAC 28.58% of 1,186 vibe findings, 64% of apps, 76.99% backend; incomplete change propagation 9.3%, forgotten obligations 4.2%; CodeRabbit notes insecure object references | Linters do not know framework route/auth semantics; Frensense has route extraction, `authz-object-access` and module-scope `PolicyScope`, but no "every route in this family requires an auth guard" class | Extend `PolicySpec` / `PolicyScope::Module` with route metadata and auth-guard predicates (session accessor, middleware, decorator, `getUser`/`getServerSession`). Lane B corpus families first; packgen hint for common guard names if needed | **P0** |
| **A2** | **Insecure security defaults in code/config**: CORS allows wildcard origin together with credentials (`origin: '*'`, `cors()`, `allow_origins=['*']` + credentials); TLS certificate verification disabled (`rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify: true`); debug mode / stack traces / detailed errors enabled in deployment; fallback or default auth secret (`SECRET_KEY = 'dev'`, hardcoded JWT fallback, default admin password) | CWE-942, CWE-295, CWE-489, CWE-209, CWE-798, CWE-1392 | Snyk/CWE profile: CWE-489, CWE-209, CWE-798, CWE-532 over-represented in AI code; BAC/auth failures often stem from demo design; config is 11.38% of vibe findings; security misconfiguration 9.11% (36.5% of apps); silent repair: Deployment Context Risk 9, Unsafe Default Retained 4; AI-service secrets +81% | Generic linters do not know whether a literal `*` is a CORS origin vs an array; TLS flag semantics are library-specific; debug flags are environment-conditional; secret entropy scanners flag random strings but miss semantic defaults like `secret`/`changeme` and miss `verify: false` entirely | Split into small, deterministic classes: `PolicySpec` named-argument literal rules (existing path, like Flask cookie flags); extend `InsecureConfigRule` for CORS/TLS/debug selectors; Lane B twin families per framework (Express/Next/FastAPI/Flask/Go) for call-shape coverage. Keep entropy-only secret detection out (§7) | **P0** |
| **A3** | **Mass assignment / over-posting**: request body or `**kwargs` bound directly into create/update model calls, letting clients set privileged fields (`is_admin`, `role`, `owner_id`, `balance`) | CWE-915 | Hidden security rules 55.5%; Input Handling 56% in Broken by Default; CodeRabbit highlights improper password handling and insecure object references; OWASP API mass-assignment pattern | Current `check.schema-validation` checks whether a schema is strict, not whether request fields flow into privileged model fields; taint sink lists do not model ORM `create`/`update` as object-binding sinks; linters cannot know which fields are privileged | Probably a new check/policy (request-to-model binding + field allowlist/guard) with corpus families for Django/FastAPI/Express/Prisma/SQLAlchemy; may reuse `check.schema-validation` facts and object-field metadata | **P1** |
| **A4** | **Client-side trusted database / missing RLS**: browser code calls a database/backend-as-a-service with a public anon key and the repo's migrations/policies do not enable row-level security for those tables; service-role key shipped to client is an immediate critical subcase | CWE-602, CWE-732, CWE-285, CWE-497 | CVE-2025-48757: 303 endpoints across 170 projects (~10.3% of 1,645 analyzed); unauthenticated read/write; CWE-732/497/359; vibe study frontend 35.92% and demo-oriented design 14.7% | Not a single-file taint flow: needs (a) client-direct DB call detection, (b) table name extraction, (c) migration/SQL policy file check for RLS enabled/policies, or a deterministic warning when service-role key appears in client bundle. Linters do not join app code with migration config | New non-dataflow check over a project file set (client call facts + migration/config facts), plus a secret-to-client rule for service-role keys. Corpus families can contain client file + migrations in positive/negative pairs; might require a small harness capability to load non-source config fragments | **P1** |
| **A5** | **LLM output / retrieved content to dangerous sink**: model completion or tool/retrieved text reaches `innerHTML`, `dangerouslySetInnerHTML`, shell, SQL, `eval`, template, file path or redirect | Final sink CWE (79, 78, 89, 94, 22, 918…) | OWASP LLM05 Improper Output Handling / LLM01 Prompt Injection; Maloyan & Namiot >85% adaptive attack success; AST05 untrusted external instructions; practical pattern is common in AI features | Existing taint engine has every sink, but not LLM response APIs as sources; generic linters treat model output as a normal string and do not propagate it | Lane A: add LLM response accessors (`response.content`, `choices[].message.content`, `completion.text`, streaming deltas, tool outputs) as `TaintSource` kinds; then existing sanitizer/sink facts do the rest. Lane B corpus families per framework (OpenAI SDK, Anthropic SDK, LangChain, Vercel AI SDK) | **P1** |
| **A6** | **Excessive agency / unguarded tool invocation**: model-selected tool or agent action executed with untrusted arguments without allowlist/confirmation; broad tool exposure | CWE-250, CWE-269 (OWASP LLM06) | OWASP LLM06 Excessive Agency; Maloyan & Namiot; AST03 over-privileged skills | Engine has no notion of tool registrations or agent actions; linters do not analyse LLM tool-call wiring | New check/hint over tool definitions and agent loops, likely sharing the skill/harness frontend for config; start as corpus families for common SDKs | **P1/P2** |
| **A7** | **Archive extraction traversal ("Zip Slip")**: archive member name flows into `extractall`/`tarfile.extract`/`unzip` without canonical-path containment | CWE-22 (CWE-23, CWE-59) | Archive extraction absent from sink lists; Broken by Default cites Zip Slip PoC though runtime blocked in Python 3.12 (vulnerable pattern still present) | Existing `taint.path-traversal` should catch a member name passed to `open`, but archive APIs are not sinks and `extractall` is treated as one call; naive path checks miss `startswith`/`normpath` pitfalls | Lane B corpus families for Python `zipfile`/`tarfile`, JS `unzipper`/`adm-zip`/`tar`, Go `archive/zip`, Rust `zip`; add extraction sinks/hints via packgen if generic mechanism needs source names | **P1/P2** |
| **A8** | **Insecure client-side token storage**: auth token/session/API key written to `localStorage`/`sessionStorage` or non-HttpOnly cookie; credentials embedded in client bundle/base64 | CWE-922, CWE-522 | Vibe study: frontend 35.92% of vulns; demo-oriented design (base64 credential exposure); cryptographic failures 9.44%; CodeRabbit improper password handling | Cookie flags already checked, but browser storage APIs are not; secret scanners may flag literal keys but not runtime token values stored in web storage | Policy/check on assignment of credential-named values or auth API results into web storage; corpus families in TS/React/Next; low engine complexity | **P2** |
| **A9** | **Hallucinated / unlisted dependency**: generated `import`/`require` references a package that does not exist or is not in the manifest/registry | CWE-829, CWE-1357 | Spracklen et al.: ≥5.2% commercial / 21.7% open-source average hallucinated packages; 205,474 unique names; 58% repeat | Needs registry existence check or lockfile/manifest join; no linter catches non-existent or typosquatted packages reliably without a network oracle | Not an offline default-pack fact. Could be a separate CLI/plugin feature over manifests + import facts; keep out of packgen until an offline "allowed packages" source is decided | **P2 / deferred** |

### 6B. Agent skill / harness candidates (separate artifact track)

These require parsing non-source artifacts (`SKILL.md`, YAML/JSON manifests,
agent settings, shell scripts, Markdown instruction files). They cannot be
delivered as default-pack facts alone; the pack can later carry detection
vocabulary, but the **first deliverable is an artifact frontend + checks**
(and a corpus format for Markdown/YAML examples).

| ID | Candidate class | CWE / framework | Evidence | Required capability | Priority |
|---|---|---|---|---|---|
| **B1** | **Prompt injection / hidden instructions in `SKILL.md` and instruction files**: hidden/obfuscated instructions, tool-override language, exfiltration directives, dynamic `!` command blocks, fetched external instructions | CWE-1426 (improper neutralization of AI inputs), AST01/AST05, OWASP LLM01 | Snyk 13.4% critical / 36.82% any flaw across 3,984 skills; Liu et al. 157 behaviourally malicious of 98,380; Yang et al. 95.5–96.1% exploitation; Maloyan & Namiot >85% attack success; AST10 | Markdown + YAML frontmatter frontend; structural extraction of code fences, `!` lines, hooks, URLs; deterministic rules + corpus bundles; natural-language classification only as an opt-in layer (engine purity: no model calls in core) | **P0 (new track)** |
| **B2** | **Insecure instructions in `CLAUDE.md`/`AGENTS.md`/code comments**: comment or repo instruction tells agent to hardcode a secret, weaken validation, embed a key, disable TLS, skip auth | CWE-798, CWE-489, CWE-209; OWASP LLM01 | Deng et al. 9 findings (0.8%), all Critical/High; Munir et al. 77.4–92.3% attack-condition weakness vs 1.7–5.1% benign; Truffle Security hardcoding advice | Markdown frontend + source comment extraction; rule set for security-relevant imperative phrases paired with code patterns; corpus families with benign vs malicious comments | **P0 (new track)** |
| **B3** | **Credential leakage in skill scripts**: debug logging of secrets, stdout printed into LLM context, secrets in comments/markdown/scripts, env-var dumps, hardcoded tokens | CWE-532, CWE-798, CWE-200 | Liu et al. credential study: 520 affected of 17,022, 1,708 issues; 73.5% debug logging; 76.3% require joint NL+code analysis; 89.6% immediately exploitable; 92.5% routine execution; secrets persist across forks; GitGuardian MCP config secrets | Reuse existing `taint.sensitive-data-in-log`/`credential-exposure` for parseable scripts, but skill execution context (stdout -> LLM) makes any secret print high severity; need Markdown narration + script joint rule and cross-file secret flow | **P1 (new track)** |
| **B4** | **Harness configuration risks**: unpinned MCP packages, broad execution grants (`Bash(python:*)`), skill shell pre-approval, committed per-machine settings, missing hook scripts, symlink escaping tree, broken imports, secrets in MCP config | CWE-829, CWE-250, CWE-538, CWE-732; AST02/AST03/AST07 | Kapner et al. 9.8% unpinned MCP, 2.5% broad execution, 3.8% skill preapproval, union 15.4%, 24.5% among MCP, 17.9% incl. conformance (current abstract); GitGuardian 24,008 unique secrets in MCP configs (2,117 valid) | JSON/TOML/YAML settings frontend + file-graph checks (PAIRWISE/SETUP scope); secret literal rule (semantic, not entropy-only) for config values; cross-file existence checks | **P1 (new track)** |
| **B5** | **Malicious / obfuscated skill scripts**: encoded payloads, download-and-execute, credential-file reads, reverse shells, hook abuse, `allowed-tools`/permission manipulation | CWE-506, CWE-829, CWE-78; AST01/AST02 | Snyk 76 payloads; Liu et al. 157 malicious, 632 vulns, Data Thieves/Agent Hijackers archetypes, 100% shadow features in advanced attacks; AST01 | Script language frontend (shell support may be required) plus textual/obfuscation checks; corpus families of benign/malicious skill bundles; sandboxing is out of scope for static engine but suspicious-command facts can be taught | **P1/P2 (new track)** |

---

## 7. Explicit non-goals

1. **Pure entropy-based secret scanning.** Gitleaks/TruffleHog-style regex and
   entropy detection is a different product shape and already widely
   deployed. Frensense should cover *semantic* secret bugs: fallback/default
   credentials, secrets written to client bundles/logs/LLM context, secret
   flow to external sinks, and secrets in agent config (B3/B4). This is the
   line the user set and the evidence supports it (GitGuardian already finds
   leaked strings; the AI-specific problem is the default/fallback and
   flow-to-context paths).
2. **Classes reliably caught by compilers/linters.** Rust `unwrap`, unchecked
   indexing, integer overflow, mutex poisoning, obvious `eval`/`unsafe`,
   formatting, naming, unused imports and most syntax/type errors. The survey
   confirms these dominate AI-code bug literature but add no detector value
   for Frensense. Exception: a memory-safety class tied to a critical CVE with
   an AI-specific pattern (e.g. integer-overflow allocation, already
   implemented, or Zip Slip where the pattern is a library sink) may still be
   in scope; this report only recommends A7 because archive APIs are not
   currently covered.
3. **Benchmark-specific tuning.** No class is proposed because of OWASP
   BenchmarkPython/CWEval/etc. The VibeVulns findings are real-world audited
   apps; prompt-generated studies (Veracode, Broken by Default) are used only
   as corroborating propensity evidence.
4. **Natural-language model calls inside the engine.** Prompt-injection or
   instruction-file detection must be deterministic rules/facts over parsed
   artifacts. An optional CLI-side LLM classifier could sit outside the
   engine, but the core must stay deterministic and offline-testable.
5. **Network-dependent package hallucination detection.** Deferred (A9) until
   a data source is designed; it is not an offline `.frc` fact.
6. **Generic race/performance/readability classes from CodeRabbit.** These are
   real AI-quality issues but mostly outside the security dataflow model, and
   concurrency/race detection is not Frensense's current strength.

---

## 8. Recommended implementation order

### Phase 0 — Corpus prototypes (no engine change)

Before adding packgen vocabulary, probe each candidate with twin examples in
the existing corpus model (see [FRENSENSE_CORPUS_GUIDE.md](FRENSENSE_CORPUS_GUIDE.md)
and [TEACHABILITY.md](TEACHABILITY.md)):

1. **A1 route auth**: one positive with an unguarded route / guard missing
   from an older handler, one negative with a shared middleware/decorator and
   guard helper in a sibling module. Try `PolicyScope::Module`.
2. **A2 security defaults**: separate families for wildcard CORS +
   credentials; TLS verification disabled; debug/error exposure; fallback
   secret. Each should be a single literal-argument condition where possible.
3. **A3 mass assignment**: request body spread into model create/update
   versus explicit field allowlist.
4. **A7 Zip Slip**: `extractall` on untrusted archive path vs
   canonical-containment guard.
5. **A5 LLM sink**: model response flowing to `innerHTML`/`eval`/shell vs
   sanitised/escaped use.

Run `frensense lint` / `frensense probe` on each family and record whether
the fact is taught by the replay gate or needs an engine/packgen change.

### Phase 1 — P0 default-pack classes (application code)

- **A1 route authentication/authorization coverage.** Reuse route metadata
  and authz facts; add module-scope route coverage. Expect some engine
  support for "route has no guard" rather than a pure corpus fact.
- **A2 insecure security defaults.** Start with the four highest-confidence,
  literal-match rules using `PolicySpec` + `InsecureConfigRule`; add
  framework-specific call shapes through Lane B corpus families. Each rule
  gets its own rule ID and CWE card so findings are reviewable.

### Phase 2 — P1 application classes

- **A4 client DB / RLS** (highest impact per finding, but needs cross-file
  project analysis).
- **A3 mass assignment.**
- **A5 LLM output to sink** (source vocabulary + corpus families).
- **A7 Zip Slip** (small, high-precision corpus batch).
- **A6 excessive agency** only if the harness frontend is already underway;
  otherwise it belongs with the artifact track.

### Phase 3 — Agent skill / harness track (new frontend)

This is a larger architectural step, so treat it as its own series of
crate-scoped changes rather than smuggling it into the default pack:

1. Define an artifact model and parser for Markdown (`SKILL.md`,
   `CLAUDE.md`, `AGENTS.md`), YAML frontmatter, and agent JSON/TOML settings.
2. Land deterministic checks for **B1** (hidden/exfil instructions, dynamic
   `!` blocks, external instruction URLs), **B2** (insecure instructions in
   instruction files/comments) and **B4** config hygiene (unpinned MCP,
   broad grants, committed per-machine settings, semantic secret literals).
3. Land **B3** cross-modal credential-leak checks, reusing existing
   log/credential taint facts where scripts are parseable.
4. **B5** malicious-script checks last (depends on shell-script support and
   more adversarial corpus work).

### Per-change gate (from AGENTS.md)

For every detector PR: unit/fixture test, corpus replay (positive alerts,
negative silent, no family regressions), purity ratchet, file-size and
clippy ratchets, public API check if surface changes, packgen `--check` if
the asset changed, findings-benchmark baseline update only when the finding
diff is intended, and a changelog entry in the crate that owns the mechanism.
Engine changes must not carry benchmark identifiers or vendor prose (see
[TEACHABILITY.md](TEACHABILITY.md) and `AGENTS.md` §4).

---

## 9. Evidence-to-class traceability

Quick lookup from the strongest evidence items to the candidate IDs:

| Evidence item | Populates |
|---|---|
| VibeVulns BAC 28.58%, incomplete propagation 9.3%, forgotten obligations 4.2%, hidden rules 55.5% | A1, A2, A3, A4, B2 |
| VibeVulns injection 16.78%, auth failures 14.84%, misconfiguration 9.11%, config 11.38%, demo design 14.7% | A1, A2, A8, A5 |
| VibeVulns supply chain 6.16%, user-dependent security 6.1% | A2 (secrets/defaults), A9, B4 |
| Veracode CWE-80 13.53%, CWE-117 12.03%, Java 28.50% | A5, B3 (output/log paths), A1 |
| Improta et al. AI over-representation of CWE-489, CWE-209, CWE-798, CWE-532, CWE-78, CWE-400, CWE-611 | A2, B3, A5 |
| Broken by Default input handling 56%, auth 44%, tools miss 97.8% of Z3-proven | A1, A3, A7, general tool-gap argument |
| Silent repair: Deployment Context Risk 9, Unsafe Default Retained 4, Weak Mitigation 36, Hardcoded Secret 10 | A1, A2, B2, B3 |
| CodeRabbit improper password handling and insecure object references; logic bugs | A1, A3, A8 |
| CVE-2025-48757 RLS, 303 endpoints / 170 projects | A4 |
| Spracklen package hallucination 5.2–21.7% | A9 |
| GitGuardian MCP config secrets 24,008 / 2,117 valid; AI-service secrets +81% | B4, A2 |
| Truffle Security hardcoding advice | A2, B2 |
| Munir et al. 77.4–92.3% comment-injection weakness | B2 |
| Snyk ToxicSkills 13.4% critical / 36.82% any flaw / 76 payloads | B1, B5 |
| Liu et al. malicious skills 157 / 632 vulns / shadow features | B1, B5, B4 |
| Yang et al. 95.5–96.1% / 71.6–74.0% exploitation, 1.99% recognition | B1 |
| Liu et al. credential study 73.5% debug logging / 76.3% cross-modal / 89.6% exploitable | B3 |
| Kapner et al. harness config rates | B4 |
| OWASP AST10 / LLM Top 10 | B1–B5, A5, A6 |

---

## 10. References

Accessed 2026-12-17 unless noted.

1. Deng, Fan, Meng. *Understanding the (In)Security of Vibe-Coded
   Applications.* arXiv:2606.23130v4.
   <https://arxiv.org/abs/2606.23130>
2. Veracode. *2025 GenAI Code Security Report.*
   <https://veracode.com/wp-content/uploads/2025_GenAI_Code_Security_Report_Final.pdf>
3. Veracode. *Spring 2026 GenAI Code Security Update.*
   <https://veracode.com/blog/spring-2026-genai-code-security/>
4. Schreiber, Tippe. *Security Vulnerabilities in AI-Generated Code: A
   Large-Scale Study...* arXiv:2510.26103.
   <https://arxiv.org/abs/2510.26103>
5. Blain, Noiseux. *Broken by Default: A Formal Verification Study of
   Security Vulnerabilities in AI-Generated Code.* arXiv:2604.05292v2.
   <https://arxiv.org/abs/2604.05292>
6. Gao et al. *A Survey of Bugs in AI-Generated Code.* arXiv:2512.05239v1.
   <https://arxiv.org/abs/2512.05239>
7. CodeRabbit. *State of AI vs Human Code Generation Report.* Dec 17, 2025.
   <https://coderabbit.ai/blog/state-of-ai-vs-human-code-generation-report>
8. Improta et al. *A Large-Scale Comparison of Code Authored by Humans and
   AI.* ISSRE 2025. arXiv:2508.21634.
   <https://arxiv.org/abs/2508.21634>
9. Bai et al. *Silent Failures in Agentic Code Repair.* arXiv:2609.10548.
   <https://arxiv.org/abs/2609.10548>
10. Spracklen et al. *We Have a Package for You! A Comprehensive Analysis of
    Package Hallucinations by Code Generating LLMs.* USENIX Security 2025.
    <https://www.usenix.org/system/files/conference/usenixsecurity25/sec25cycle1-prepub-742-spracklen.pdf>
11. GitGuardian. *State of Secrets Sprawl 2026.* Mar 17, 2026.
    <https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026>
12. Truffle Security. *LLMs are Teaching Developers to Hardcode API Keys.*
    Dec 12, 2024.
    <https://trufflesecurity.com/blog/llms-are-teaching-developers-to-hardcode-api-keys>
13. Escape.tech. *The State of Security of Vibe Coded Apps.*
    <https://escape.tech/state-of-security-of-vibe-coded-apps>
14. Palmer, M. *Statement on CVE-2025-48757.* May 29, 2025.
    <https://mattpalmer.io/posts/2025/05/statement-on-CVE-2025-48757>
15. Munir et al. *Hidden in the Comments: A Context-Injection Attack Surface
    in Code LLMs.* arXiv:2610.05139.
    <https://arxiv.org/abs/2610.05139>
16. Snyk. *ToxicSkills: Malicious AI Agent Skills.* Feb 5, 2026.
    <https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub>
17. Liu et al. *Malicious Agent Skills in the Wild: A Large-Scale Security
    Empirical Study.* arXiv:2602.06547.
    <https://arxiv.org/abs/2602.06547>
18. Yang et al. *Towards a Risk Assessment of Malicious Skill Files in Coding
    Agents.* arXiv:2608.05223.
    <https://arxiv.org/abs/2608.05223>
19. Liu et al. *How Your Credentials Are Leaked by LLM Agent Skills: An
    Empirical Study.* arXiv:2604.03070v2.
    <https://arxiv.org/abs/2604.03070>
20. Kapner et al. *Scanning the Harness: An Empirical Study of Supply-Chain
    Defects in AI Coding-Agent Configurations.* arXiv:2609.07360.
    <https://arxiv.org/abs/2609.07360>
21. Maloyan, Namiot. *Prompt Injection Attacks on Agentic Coding Assistants:
    A Systematic Analysis of Vulnerabilities in Skills, Tools, and Protocol
    Ecosystems.* arXiv:2601.17548.
    <https://arxiv.org/abs/2601.17548>
22. OWASP. *Agentic Skills Top 10 (AST10).*
    <https://github.com/OWASP/www-project-agentic-skills-top-10>
23. OWASP. *Top 10 for LLM Applications 2025.*
    <https://genai.owasp.org/llm-top-10/>
24. Frensense repository docs: [TEACHABILITY.md](TEACHABILITY.md),
    [FRENSENSE_CORPUS_GUIDE.md](FRENSENSE_CORPUS_GUIDE.md).
