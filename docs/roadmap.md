# Code Reviewer: principles and roadmap

Set by the product owner on 2026-11-27. Every change to this tool follows this document.

## Why this tool matters

The review decides whether code TForge may build products on, sell or release is correct and safe. Its result
must be right. The aim, for this release and every one after it, is to equal or beat the best software companies
and code-checking products. Whether we get there remains to be seen; that we always aim for it is not negotiable.

We take the time to do this properly. There is no deadline that justifies a shortcut, a guess or a
proof-of-concept that is presented as finished.

## Principles (apply to every finding, rule and report)

1. **No assumptions.** If the tool cannot prove something is safe, it does not call it safe. Nothing is rated lower
   because it is *probably* fine. (Example: SQL with column names built in is HIGH until the names are checked
   against an allow-list, because the tool cannot prove no caller passes a name from a request.)
2. **No single check is trusted alone.** Conclusions are layered: several independent checks look at the same
   risk (code patterns, a second engine, dependency databases from more than one source, data-flow tracing,
   threat model, human sign-off). Where two checks disagree, the report shows both and the stricter one counts.
3. **Nothing left out, nothing hidden.** Every document given to the tool is applied and listed with its
   fingerprint. Every limit of the analysis (languages without rules, time limits, skipped folders) is shown.
   Nothing is silently dropped; organisational duties are shown as notifications, never as passed or failed.
4. **Accuracy is measured, not claimed.** Every rule has a planted flaw it must catch and a safe look-alike it
   must not flag (the benchmark), and real-world accuracy is measured from reviewers' "agree / false alarm"
   feedback. A rule that is wrong too often is fixed or demoted, never quietly kept.
5. **Strict by default.** The gate fails at MED unless the project owner deliberately chooses otherwise, and the
   report says so.
6. **Our IP never leaves unprotected.** No raw code, secret or personal information is ever sent to an outside
   service. Anything sent (from Stage 2) is masked first, and what is sent can be inspected before sending.
7. **People decide until the tool has earned trust.** The tool prepares the evidence; named senior developers or
   managers sign off, and the sign-off is recorded.

## Stages (the product owner decides when a stage is complete)

| Stage | What the tool does | Moves on when (proposed, to be confirmed by the product owner) |
|---|---|---|
| **1. Automated review, no AI** (now) | Checks code with its own rules and open-source scanners only. Senior developers and management review its results and give feedback; the tool is improved from that feedback. | Benchmark: every rule catches its planted flaw, 0 false alarms. Real projects: at least 20 reviews with senior feedback; no real critical or high issue missed that a senior reviewer found; false alarms below 10% for every rule; every document given to the tool applied in full. |
| **2. AI joins the review, IP protected** | An AI model reviews alongside the rules (business logic, "can user A see user B's data"). Before any of that: masking of TForge IP (code details, names, secrets, personal information) is built and tested, and nothing unmasked can be sent. The AI never removes a finding and never changes the result on its own; anything it cannot evidence is marked "needs a human check". | Masking proven by tests on real projects (nothing identifying leaves); AI findings measured like rules (agreement with senior reviewers); no AI-only conclusion accepted without evidence. |
| **3–4. The tool does the final review** | The tool's result is trusted for the final review; people spot-check. | Long-run accuracy at or above senior reviewers on the same code; agreed by management. |
| **5. AI fixes what it finds** | Only once trust in the results is complete ("200% trust"): the tool proposes fixes, which are reviewed by the tool itself and by people before they are used. | Decided by management when Stage 3–4 results justify it. |

## How work is planned

- Assess the current state, research how the best companies and tools do it, plan, review the plan, improve it,
  and present it for approval before building.
- Every change ships with tests, keeps the benchmark at 100% caught and 0 false alarms, passes the tool's own
  review, and is recorded in CHANGELOG.md with the reason.

## Current improvement plan (Stage 1)

Done: Phase 1 (stable counts, coverage, benchmark, labelling, re-runs, private repository tokens), accuracy fixes
from real reviews (0.9.1, 0.9.3), notifications and the policy register (0.9.2).

Next, in order:
1. **Every policy, every review:** POPIA section by section, EU AI Act (Art 5 screening, risk classification,
   remaining duties), NIST AI RMF through the crosswalk, the five ISO 42001 templates as project checklists,
   NIST SSDF mapping, TForge policies when supplied.
2. **Trust and layering:** verdict "Passed the automated review: senior sign-off required" with a recorded
   sign-off; "agree / false alarm" feedback with per-rule real-world accuracy; a confidence label on every finding
   (Confirmed / Likely / Needs a human check); a second independent engine for each risk where one exists.
3. **Wider and deeper security:** Opengrep and licence-checked community rules, new TForge rules (SSRF, path
   traversal, file upload, deserialization, prototype pollution, JWT, cookies, CSRF), framework-aware access
   checks, JavaScript audit for npm/pnpm/yarn plus OSV-Scanner (malicious packages), install scripts, GitHub
   Actions, SBOM, approved-stack check (latest Node.js and Python), Secure-by-Design rules (default passwords,
   admin MFA), automatic threat model, Scorecard-style checks for repository links.
4. **AI applications (as code under review):** rules for the OWASP LLM and Agentic Top 10 in the code being
   reviewed, data-flow tracing of personal data into prompts and outside services, Notes for Reviewers checked
   against the settings.
5. **Live testing (with permission, test copies only):** jailbreak and prompt-injection testing, OWASP ZAP, fuzz
   testing of input handlers, the tool's own ASVS self-assessment.

Moved to Stage 2 (not built in Stage 1): the AI review itself, IP masking for anything sent to an AI model.
