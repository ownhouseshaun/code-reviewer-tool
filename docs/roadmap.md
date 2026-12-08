# Code Reviewer: principles, roadmap and progress

Set by the product owner on 2026-11-27. Every change to this tool follows this document, and every pull request
updates the checkboxes below in the same change. Nothing is ticked without its "done when" being met.

**Detailed plans** (what exactly, how, tests, done when, dependencies, risks, estimates for every open step):
[Stage 1](plan/stage-1.md) · [Stage 2](plan/stage-2.md) · [Stages 3–5](plan/stage-3-5.md).

**How to read the plan:** `[x]` done (with the version it shipped in) · `[ ]` to do · `[~]` in progress ·
`[!]` blocked (with what it waits for). Step IDs (e.g. `1.C.4`) are used in pull requests and the changelog.

## Why this tool matters

The review decides whether code TForge may build products on, sell or release is correct and safe. Its result
must be right. The aim, for this release and every one after it, is to equal or beat the best software companies
and code-checking products. Whether we get there remains to be seen; that we always aim for it is not negotiable.
We take the time to do this properly: no deadline justifies a shortcut, a guess, or a prototype presented as finished.

## Principles (apply to every finding, rule and report)

1. **No assumptions.** If the tool cannot prove something is safe, it does not call it safe. Nothing is rated lower
   because it is *probably* fine.
2. **No single check is trusted alone.** Independent checks look at the same risk; where they disagree, the report
   shows both and the stricter one counts.
3. **Nothing left out, nothing hidden.** Every document given to the tool is applied and listed with its fingerprint;
   every limit of the analysis is shown; organisational duties are notifications, never passed or failed.
4. **Accuracy is measured, not claimed.** Planted flaws and safe look-alikes for every rule (the benchmark), and
   real-world accuracy from senior reviewers' feedback. A rule that is wrong too often is fixed or demoted.
5. **Strict by default.** The gate fails at MED unless the project owner deliberately chooses otherwise.
6. **Our IP never leaves unprotected.** No raw code, secret or personal information is sent to any outside service.
7. **People decide until the tool has earned trust.** The tool prepares the evidence; named seniors sign off.
8. **A stage is finished only when it is completely finished.** Work never moves to the next stage until every step
   of the current one is done, tested and properly reviewed, and its exit gate is met and signed off. No step is
   skipped, deferred into the next stage or ticked as "good enough". A step that turns out to be impossible is
   brought to the product owner, never quietly dropped.

## The stages at a glance

| Stage | What the tool does | Status |
|---|---|---|
| 1 | Automated review with its own rules and open-source scanners, **no AI**. Seniors give feedback; the tool improves. | **In progress** |
| 2 | AI joins the review, **only after** masking of TForge IP is built and proven. | Not started (AI review locked) |
| 3–4 | The tool is trusted to do the final review; people spot-check. | Not started |
| 5 | AI proposes fixes for what the tool finds, only with complete trust. | Not started |

The product owner decides when a stage is complete, using its exit gate. **No work on a stage begins until the
previous stage is complete: every step `[x]`, tested, reviewed, and the exit gate signed off (principle 8).**

---

## Stage 1: Automated review, no AI

**Order of work (agreed 2026-11-27):** first build everything the system needs (rest of 1.B, all of 1.C, 1.D,
1.E); then verify it independently against well-known deliberately vulnerable public apps and fix every miss
(1.B.13); only then involve people: senior feedback (1.B.10, 1.G), live testing (1.F), IT for the installed app
(1.A.9). TForge policies (1.C.15) are added whenever they arrive. Known limit even when Stage 1 is complete:
without AI the tool cannot reliably judge business logic ("can user A see user B's records"); senior review covers
it until Stage 2.

### 1.V Verification (comes before any further features)
Rule set by the product owner (2026-11-30): TForge's own projects are never used for testing. Testing uses pairs
of realistic, complex test applications written for the purpose: a **bad** version with planted flaws (the tool
must catch every one at the right severity) and a **good** version with every flaw fixed (the tool must report
nothing at MEDIUM or above), each with an answer key.
- [x] 1.V.1 Test pair 1: Claims Portal (Python API, AI assistant, Node admin, front end, Docker), 40 planted flaws, answer key, baseline recorded: bad 31 of 40 caught, good 0 findings (0.9.8)
- [x] 1.V.2 Fix what test pair 1 found in the tool: false alarm F1, hidden flaw D1, severities D2, double count D3, missed log data D4 (0.9.7)
- [x] 1.V.2a Fix what test pair 1 found, round 2: D5 npm in Docker, D6 missing tool makes the review Incomplete, D7 Bandit no longer hides a different nearby flaw, D8 both secret scanners run, D9/D10 one flaw one finding (0.9.7)
- [x] 1.V.3 More test pairs covering other stacks and risks (TypeScript/Next.js, Django, an AI agent with tools, a Go or Java service to show language gaps honestly). Done: test pair 2 PayDesk (Next.js, 36 of 40 in 0.9.11), test pair 3 ExpenseDesk (Django, 17 of 40 before fixes, 36 of 40 in 0.9.12), test pair 4 AgentDesk (AI agent with tools, 18 of 40 before fixes, 38 of 40 in 0.9.14), test pair 5 LoanDesk (Go: 2 of 40 and Incomplete in 0.9.14 with no Go rules; 37 of 40 in 0.9.16 with Go support) (0.9.14)
- [ ] 1.V.4 Comparison with free tools and public benchmarks on the same test pairs and benchmark projects
- [ ] 1.V.5 Every test pair re-run automatically on every change: good stays clean, bad stays fully caught
- [x] 1.V.6 Every review runs twice on the same code and the two results are compared; any difference makes the result Incomplete and keeps every finding from both runs (0.9.6)

### 1.A Foundations
- [x] 1.A.1 Three versions on one engine: command, installed app, web app (0.7.0)
- [x] 1.A.2 Per-project profile that changes the checks; new and existing stages (0.8.0)
- [x] 1.A.3 Delete projects and reviews; South African time everywhere (0.8.0)
- [x] 1.A.4 Graded result: Ready to release / Not ready yet / Blocked / Incomplete (0.8.2)
- [x] 1.A.5 Windows zips unpacked correctly; pip-audit reads pyproject and lock files; locked dependencies (0.8.3)
- [x] 1.A.6 Command version shows progress and reviews zips directly (0.8.4)
- [x] 1.A.7 Strict gate is the default; "standard" only by the owner's choice (0.9.3)
- [x] 1.A.8 AI review locked until Stage 2 (0.9.4); profile wording says so (0.9.5)
- [!] 1.A.9 Installed app allowed to run on TForge PCs. *Waits for:* IT decision on code signing or allow-listing (SentinelOne)
- [ ] 1.A.10 Move the repository to Bitbucket. *Done when:* CI, Docker build and self-review run there
- [ ] 1.A.11 Docker health check. *Done when:* `docker ps` shows the web app healthy and the Trivy note is gone
- [x] 1.A.12 New or existing asked when a project is added; new projects start with a project brief (product, users and access, scope, POPIA, AI screening, services, hosting, quality, sector, operations) that gives advice on what is missing, a product and development plan, and the profile filled in; the Stage setting is removed from the profile (0.9.22); rebuilt around development projects with a dated timeline, sprint plan, engineering standards and risk register, and only the questions that apply shown (0.9.24)

### 1.B Accuracy and trust
- [x] 1.B.1 Same code gives the same counts (analysis time limits are coverage notes) (0.9.0)
- [x] 1.B.2 Coverage section: languages, what checked them, gaps, limits, what was left out (0.9.0)
- [x] 1.B.3 Accuracy benchmark: planted flaw and safe look-alike for every rule, shown in reports (0.9.0)
- [x] 1.B.4 Reports name the code reviewed; wrong-project warning (0.9.0)
- [x] 1.B.5 Re-run without uploading again; code and typed token kept 1 hour, then deleted (0.9.0)
- [x] 1.B.6 Private repositories: token field, "?" help, encrypted saved tokens for admins (0.9.0)
- [x] 1.B.7 Accuracy fixes from real reviews: SQL rule split, public URLs not redacted (0.9.1); built SQL names HIGH (0.9.3)
- [ ] 1.B.8 Verdict wording "Passed the automated review: senior sign-off required". *Done when:* no report says "safe" or "ready" without it
- [ ] 1.B.9 Senior sign-off record per review (name, role, date, decision, comment). *Done when:* recorded, audited, shown on the report
- [ ] 1.B.10 "Agree / False alarm" on every finding. *Done when:* stored per rule, with who and why
- [ ] 1.B.11 Real-world accuracy per rule in reports; rules above 10% false alarms flagged for fixing. *Done when:* shown on every report
- [ ] 1.B.12 Confidence label on every finding: Confirmed / Likely / Needs a human check. *Done when:* every rule has one and reports show it
- [ ] 1.B.13 Benchmark extended with public deliberately vulnerable apps (e.g. OWASP Juice Shop) as test data only. *Done when:* catch rate per class reported
- [ ] 1.B.14 Second independent check for each risk class (layering). *Done when:* a table shows, per risk class, which two or more checks cover it, and gaps are listed
- [ ] 1.B.15 Feedback loop closed: every reported miss or false alarm becomes a permanent benchmark case. *Done when:* the first five real feedback items have gone through it

### 1.C Every policy, every review
- [x] 1.C.1 Organisational duties shown as notifications, never passed or failed (0.9.2)
- [x] 1.C.2 Policy register on every report: every document, fingerprint, how it is applied (0.9.2)
- [x] 1.C.3 ISO 42001, 27001, 9001 mapping verified against the official texts; re-supplied documents identical (0.9.2)
- [ ] 1.C.4 POPIA in full: every section that places a duty (conditions s8–s25, s26–35, s55, s57–58, s69, s71, s72) mapped as code / evidence / notification. *Done when:* register shows POPIA APPLIED
- [ ] 1.C.5 POPIA code checks: privacy notice and consent, access/correction/deletion, minimality, retention jobs, marketing consent (s69), automated decisions with human review (s71), transfers (s72)
- [ ] 1.C.6 POPIA 2025 regulation amendments (eServices breach reporting, recorded marketing consent)
- [~] 1.C.7 EU AI Act Art 5 prohibited-practice screening in the profile (from the ISO 42001 screening template); any "yes" is a BLOCKER. Started in 0.9.22: a new project's brief screens the Art 5 practices and any "yes" is a "Stop: must not be built" item in its advice and plan. Still to do: existing projects, and a BLOCKER in the review
- [ ] 1.C.8 EU AI Act risk classification (prohibited / high-risk Annex III / transparency / minimal) and the duties that follow (Art 9–15, 17, 26, 27, 72, 73, 4, 50, 53–55). *Done when:* register shows the EU AI Act APPLIED
- [ ] 1.C.9 Art 50 transparency checked in code (users told they deal with AI; AI content labelled)
- [ ] 1.C.10 NIST AI RMF: all functions, categories and subcategories mapped. *Done when:* register shows NIST APPLIED
- [ ] 1.C.11 Crosswalk links: each NIST item shows its ISO 42001 clause
- [ ] 1.C.12 The five ISO 42001 templates as per-project checklists, shown on each report
- [ ] 1.C.13 NIST SSDF (SP 800-218) mapping (PW.7, PW.8 and related practices)
- [ ] 1.C.14 Every finding cites every document it relates to; public texts (POPIA, EU AI Act, NIST) quoted, ISO by number and title only
- [!] 1.C.15 TForge policies turned into checks. *Waits for:* the AI, privacy, information security and acceptable-use policies

### 1.D Wider and deeper security
- [ ] 1.D.1 Engine: Opengrep (follows data between functions); licence-checked community rules for the OWASP Top 10 (2025), bundled offline
- [x] 1.D.2 New TForge rules: SSRF, path traversal, open redirect, file upload, deserialization, prototype pollution, weak JWT, cookie flags, CSRF, unsafe YAML (each with planted flaw and safe look-alike). Done in 0.9.9 for Python and JavaScript/TypeScript: SSRF, path traversal and upload file names, open redirect, deserialization (pickle, yaml, node-serialize), prototype pollution, JWT (alg none, decode without verify, no expiry), cookie flags, weak password hashing, account enumeration (JS), SQL in template strings, database passwords in connection addresses, Next.js source maps and browser-exposed secrets. Finished in 0.9.12: CSRF (`@csrf_exempt`), upload type validators and size limits, XXE, template injection, `|safe` / `mark_safe`, `fields = "__all__"`, the `random` module for tokens, account enumeration in any code shape (Python) (0.9.12)
- [~] 1.D.3 Framework-aware login and permission checks: Express, Hono, Fastify, Next.js, FastAPI, Flask, Django. Done in 0.9.11 for Next.js (route handlers, middleware.ts / proxy.ts matchers and public paths), FastAPI (route and router dependencies, HTTP login middleware), Flask (login decorators, before_request) and Express: a route table in every technical report, routes with no login check, admin routes without a role check (role helpers recognised across files), middleware that leaves the API out. Django added in 0.9.12 (`urls.py` linked to views, `LoginRequiredMiddleware` and `@login_not_required`, permission decorators and mixins, REST framework default permissions) with Django security settings. Still to do: Hono, Fastify
- [ ] 1.D.4 JavaScript package audit chosen by lock file (npm / pnpm / yarn); "Not applicable" vs NOT RUN
- [ ] 1.D.5 OSV-Scanner as a second library check, including known malicious packages
- [ ] 1.D.6 Risky install scripts; unpinned or unsafe GitHub Actions
- [ ] 1.D.7 CycloneDX SBOM with every review
- [ ] 1.D.8 Approved stack: latest Node.js LTS and Python (older but supported: MED; end of life: HIGH); build structure (lock file, pinned package manager, TypeScript strict, lint and tests in CI, Dockerfile practice)
- [ ] 1.D.9 Secure-by-Design rules: default or shared passwords, multi-factor login on admin areas; vulnerability classes the project is free of
- [ ] 1.D.10 Automatic threat model (entry points, trust boundaries, data flows), confirmed by the owner; required for new projects
- [ ] 1.D.11 Scorecard-style supply-chain checks for repository links (pinned steps, signed releases, tests in CI)

### 1.E AI applications under review (rules, not AI)
- [~] 1.E.1 Rules for the OWASP LLM Top 10 (2026) and Agentic Top 10 in reviewed code (system-prompt secrets, tools without allow-list, AI output into SQL/shell/HTML, no limits, keys in browser, unpinned MCP servers, prompts stored with personal data) Started in 0.9.14 (Python): tools that run model input as SQL or code, fetch any URL, open any path, move money or delete without approval, send to any address; tool dispatch by getattr; tool results not marked as data; instructions to follow outside content; system prompt built from arguments; no step limit; refusals not handled
- [~] 1.E.2 Data-flow tracing of personal data and secrets into prompts, analytics, error trackers, telemetry and outside calls. Started in 0.9.14: whole personal records sent to the AI provider (Python, JS/TS), AI tracing services (LangSmith) inventoried; 0.9.18: identity and financial details sent in SMS, email, chat and webhook calls (Python, JS/TS, Go)
- [ ] 1.E.3 Notes for reviewers checked against the settings (contradictions flagged)
- [ ] 1.E.4 "OpenRouter, Anthropic models only" approval enforced in code

### 1.F Live testing (with permission, test copies only)
- [ ] 1.F.1 Jailbreak and prompt-injection testing of AI apps (promptfoo or garak)
- [ ] 1.F.2 OWASP ZAP scan of a running test copy
- [ ] 1.F.3 Fuzz testing of input handlers
- [ ] 1.F.4 The Code Reviewer itself: ASVS 5.0 Level 2 self-assessment, threat model, report retention and automatic deletion, ZAP scan

### 1.G Stage 1 exit gate (proposed; the product owner confirms the numbers)
- [ ] 1.G.1 Benchmark: every rule catches its planted flaw, 0 false alarms (currently met: 28 of 28, 0)
- [ ] 1.G.2 At least 20 real reviews with senior feedback recorded (1.B.10)
- [ ] 1.G.3 No critical or high issue found by a senior reviewer that the tool missed, over those reviews
- [ ] 1.G.4 Real-world false alarms below 10% for every rule
- [ ] 1.G.5 Every document given to the tool shows APPLIED in the register (except TForge policies not yet supplied)
- [ ] 1.G.6 Product owner and management sign off Stage 1

---

## Stage 2: AI joins the review, IP protected
- [ ] 2.0 Local model evaluated (nothing leaves TForge) against an outside model on the benchmarks
- [ ] 2.1 Masking design approved: what is masked (code identifiers, names, strings, comments, file paths, product names, URLs, secrets, personal information) and how it is reversed only inside TForge
- [ ] 2.2 Masking built; nothing unmasked can be sent (enforced in code, not by setting)
- [ ] 2.3 Masking test suite on real TForge projects: nothing identifying leaves (automated check plus manual inspection of dry runs)
- [ ] 2.4 Dry-run inspection page: see exactly what would be sent before anything is sent
- [ ] 2.5 Supplier contract and POPIA s72 transfer basis in place for the AI provider (organisational)
- [ ] 2.6 AI review rules: never removes a finding or changes the result; every AI finding shows evidence; otherwise "needs a human check"
- [ ] 2.7 AI findings measured against senior reviewers like rules (agreement rate)
- [ ] 2.8 Unlock procedure: who may switch on `CODE_REVIEWER_STAGE2_AI`, recorded
- [ ] 2.9 Stage 2 exit gate: masking proven; AI agreement at the agreed level; product owner sign-off

## Stages 3–4: the tool does the final review
- [ ] 3.1 Shadow mode: tool and seniors review the same changes independently; results compared
- [ ] 3.2 Agreement metrics per risk class over time; disagreements analysed and fixed
- [ ] 3.3 Spot-check process defined (which reviews people still check, and how often)
- [ ] 3.4 Tool used as the final review for agreed project types, with sign-off recorded
- [ ] 3.5 Stage 3–4 exit gate: long-run accuracy at or above senior reviewers; management approval

## Stage 5: AI fixes what the tool finds
- [ ] 5.1 Fixes proposed as changes (never applied automatically), each with its reason
- [ ] 5.2 Every proposed fix is reviewed by the tool itself (no new findings) and by a person before use
- [ ] 5.3 Fix quality measured (accepted, rejected, reworked)
- [ ] 5.4 Stage 5 start decided by management when Stage 3–4 results justify it

---

## How work is planned and recorded
- Assess the current state, research how the best companies and tools do it, plan, review the plan, improve it,
  present it for approval, then build.
- Every change ships with tests, keeps the benchmark at 100% caught and 0 false alarms, passes the tool's own
  review, names its step IDs in the pull request and CHANGELOG.md, and ticks them here.
