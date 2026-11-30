# Stage 1 detailed plan: automated review, no AI

Every open step in [the roadmap](../roadmap.md) has a section here: what exactly is built, how, how it is tested,
when it counts as done, what it depends on, and the risks or open questions. Estimates are working days of
building and testing; elapsed time is longer because steps that need people (senior feedback, IT, live testing)
wait on them. Nothing is ticked until its "done when" is met and it has been reviewed (principle 8).

**Every step, without exception, also has to:** come with automated tests; keep the benchmark at 100% caught and
0 false alarms; pass the tool's own review at the strict gate; be recorded in CHANGELOG.md with its step ID; and
leave the reports honest about anything it does not cover.

Order of work: build (1.B, 1.C, 1.D, 1.E) → verify against public benchmarks (1.B.13) → people (1.B.10, 1.F,
1.A.9, 1.G).

---

## 1.V Verification (before any further features)

### 1.V.1 Test pair 1: Claims Portal
- **What:** a realistic customer insurance-claims portal in two versions, kept in `tests/fixtures/claims_portal/`,
  with `ANSWER-KEY.md` beside them (never inside what is reviewed).
- **Done when:** both versions and the answer key are reviewed by the product owner, and the baseline is recorded
  (done: 26 of 40 caught fully, 1 partly, 3 too low, 10 missed; 1 false alarm on the good version).

### 1.V.2 Fix what test pair 1 found
- **F1:** the log rule must not treat token *counts* (`input_tokens`, `output_tokens`, `max_tokens`) as secrets;
  the good version's line becomes a safe look-alike in the benchmark.
- **D1:** merge findings only when they are on the same code (overlapping lines), never by 10-line blocks; the
  second unprotected admin route must appear.
- **D2:** TForge data-flow rules: request data reaching `pickle.loads`, unsafe `yaml.load`, `shell=True` commands
  → critical, with planted flaws and safe look-alikes.
- **D3:** one finding per account-enumeration flaw.
- **D4:** personal information reached through calls (`body.get('phone')`) recognised in log lines.
- **Done when:** the good version reports nothing at MEDIUM or above, all five are fixed with tests, and the bad
  version's result is re-recorded. Steps planned elsewhere (1.D.2, 1.D.3) close the other misses.

### 1.V.3 More test pairs
- **What:** at least four more pairs, each realistic and complex: a TypeScript/Next.js app with an API and
  database; a Django app with roles; an AI agent with tools, retrieval and MCP; a Go or Java service (to show
  honestly where rules do not exist yet). Each with 30+ planted flaws spread over every risk class and an answer key.
- **Done when:** each pair has a recorded baseline and its own fix list.

### 1.V.4 Comparison with free tools and public benchmarks
- **What:** run Semgrep (public rules), CodeQL (open-source code only, so only on the public benchmarks and our own
  test pairs, never TForge code), SonarQube Community, Bandit, njsscan, and the dependency and secret scanners on
  the same test pairs and on public benchmarks with known answers (OWASP Benchmark for Python, OpenSSF CVE
  Benchmark). Count found, missed and false alarms per tool and per kind of flaw.
- **Done when:** a comparison table is published, and every flaw another tool finds that ours misses is fixed or
  recorded with the reason.

### 1.V.5 Test pairs on every change
- **What:** a test runs every pair on every change: the good version must stay clean, and the bad version must
  keep catching every flaw already caught (no going backwards); the answer key's results are checked automatically.
- **Done when:** CI fails on any regression.

## 1.A Foundations

### 1.A.9 Installed app allowed to run on TForge PCs
- **What:** the Windows installed app is blocked by SentinelOne because it is unsigned and built with PyInstaller
  (a pattern malware also uses).
- **How:** prepare a one-page request for IT with: what the app does, that it only reads code, the SBOM (1.D.7),
  its own review report, the SHA-256 of each release, and two options:
  (a) **code signing**: TForge obtains a code-signing certificate (an OV/EV certificate from a public CA, or a
  cloud signing service); CI signs every release with it, so SentinelOne and Windows SmartScreen can trust the
  publisher rather than each file;
  (b) **allow-listing**: IT adds an exclusion in SentinelOne by certificate or by hash for each release.
  Signing is preferred: it survives updates, and tampered copies fail verification.
- **Tests:** a signed build installs and runs on a standard TForge PC with no exception prompts; `signtool verify`
  passes in CI; an unsigned or altered copy is rejected.
- **Done when:** the app runs on a standard TForge PC through the normal IT policy, and the release process
  produces signed builds automatically.
- **Depends on:** IT and a certificate purchase decision. **Estimate:** 1 day once IT decides.
- **Risk:** if neither option is approved, Stage 1 finishes with two versions (web and command), which the original
  brief allows; the decision is recorded.

### 1.A.10 Move the repository to Bitbucket
- **What:** TForge's code lives in Bitbucket; the tool should too, with the same checks it has on GitHub.
- **How:** push the full history to a Bitbucket repository; translate `.github/workflows` to
  `bitbucket-pipelines.yml` (lock check, tests, self-review at the strict gate, Docker build, installer builds);
  set branch restrictions (no direct pushes to main, pull requests need a passing pipeline and an approval); keep
  GitHub as a read-only mirror until the team confirms, then archive it.
- **Tests:** a test pull request in Bitbucket runs the full pipeline green; a deliberately failing test blocks the
  merge.
- **Done when:** development happens in Bitbucket with the same gates; the README and docs point there.
- **Depends on:** a Bitbucket workspace and permission. **Estimate:** 1–2 days.

### 1.A.11 Docker health check
- **What:** Docker should report whether the web app is healthy (Trivy notes its absence).
- **How:** split the Dockerfile into two build targets, `cli` (the command; short-lived, no health check) and
  `web` (with `HEALTHCHECK` calling `/healthz` using Python's standard library, so no extra tools in the image).
  Update the run commands in the docs.
- **Tests:** `docker inspect` shows `healthy` for the web container within 30 seconds; Trivy no longer reports
  the missing health check; the CLI container is unaffected.
- **Done when:** both targets build in CI and the docs use them. **Estimate:** 0.5 day.

---

## 1.B Accuracy and trust

### 1.B.8 Verdict wording that never overstates
- **What:** an automated review cannot prove code is safe (Meta's own analysers find about half of severe bugs).
  The wording must say what was achieved and what is still required.
- **How:** results become: **Passed the automated review: senior sign-off required** / **Not ready yet** /
  **Blocked** / **Incomplete**. After sign-off (1.B.9): **Approved by <name> (<role>) on <date>**, **Approved with
  conditions**, or **Rejected**. Every report's first lines, the review page, project lists and the command use
  the same words. The phrase "Ready to release" is retired.
- **Tests:** a test scans every generated report and page and fails if "safe" or a release-ready claim appears
  without the sign-off wording.
- **Done when:** no output anywhere claims readiness without the sign-off requirement or a recorded sign-off.
- **Estimate:** 1 day.

### 1.B.9 Senior sign-off record
- **What:** the named person who approves a release, recorded and bound to the exact report they approved.
- **How:** a new user role, **reviewer** (between viewer and admin). On the review page, reviewers see a sign-off
  panel: decision (approve / approve with conditions / reject), conditions, comment. The record stores name, role,
  time (SAST), decision, conditions and the **SHA-256 of `review.json`**, so a sign-off can never be moved to a
  different report. Records are append-only (a change of mind is a new record) and written to the audit log.
  Command version: `code-reviewer sign-off review-output/ --name ... --decision ...` writes `sign-off.json` beside
  the reports. A sign-off is refused while BLOCKERs are open.
- **Tests:** viewers cannot sign off; a sign-off on an edited report fails verification; BLOCKERs block approval;
  the audit log has the entry; reports and pages show the sign-off.
- **Done when:** every approved review shows who approved it, when, and the report hash.
- **Estimate:** 2–3 days.

### 1.B.10 "Agree / False alarm" feedback and "Missed issue" reports
- **What:** Google keeps a check only if developers act on what it reports; Meta promotes a rule only when it is
  precise. We need the same signal from TForge's seniors.
- **How:** reports are static files with no scripts (by design), so feedback lives on the review page: each
  finding gets **Agree**, **False alarm** (a reason is required: not reachable / test only / rule misread the code /
  mitigated elsewhere, plus free text) and **Not sure**. Stored per finding fingerprint with rule ID, project,
  review, user and time. Feedback never changes the result (only the owner's known-issue decisions do).
  A **Missed issue** form lets a senior report something the tool should have found (file, line, kind, severity);
  every miss becomes a planted case for the benchmark and a rule fix (1.B.11).
- **Tests:** feedback is stored and shown; it never changes counts or the verdict; missed-issue reports are
  listed per project and exported.
- **Done when:** seniors can give feedback on every finding and report misses; data is exportable (CSV/JSON).
- **Estimate:** 2–3 days.

### 1.B.11 Real-world accuracy per rule
- **What:** turn the feedback into accuracy numbers, and act on them.
- **How:** per rule: findings shown, judged, agreed, false alarms, false-alarm rate, and **action rate** (the
  finding disappeared in a later review of the same project because it was fixed). A rule with more than 10% false
  alarms over at least 10 judged findings is marked **under review** on every report; it keeps counting (strict),
  and fixing it means adding the reported case as a safe look-alike to the benchmark and changing the rule until
  the benchmark is clean. Missed issues per risk class are shown too.
- **Tests:** synthetic feedback produces the right rates; the threshold marks a rule; the report shows each
  rule's track record.
- **Done when:** every report shows the real-world record of the rules that produced its findings.
- **Estimate:** 1–2 days.

### 1.B.12 Confidence label on every finding
- **What:** say how certain each finding is, so nothing uncertain looks certain and nothing certain is waved away.
- **How:** every rule declares `confidence`: **Confirmed** (the pattern is the flaw: a live-format secret, request
  data reaching `eval` through traced data flow, a vulnerable package version installed), **Likely** (strong
  pattern, context could change it), **Needs a human check** (cannot be decided from code alone, e.g. column names
  built at run time). Outside scanners are mapped: Bandit's own confidence field; dependency advisories are
  Confirmed for "vulnerable version present" with "reachability not checked" stated. Confidence never lowers
  severity (principle 1); it tells the reviewer where to look first.
- **Tests:** every TForge rule must declare a confidence (test fails otherwise); reports show it on every finding.
- **Done when:** 100% of findings carry a label. **Estimate:** 1–2 days.

### 1.B.13 Independent verification against public, deliberately vulnerable apps
- **What:** measure the tool against code whose flaws are documented by others, instead of only our own examples.
- **How:** a benchmark harness downloads pinned versions (exact commit and checksum) of well-known, openly licensed,
  deliberately vulnerable projects, used as test data only and never shipped: OWASP Juice Shop (TypeScript/Node),
  OWASP NodeGoat (Node), a deliberately vulnerable Python/Django app, the OWASP Benchmark (Java; it has a published
  answer key for about 2,700 test cases and will honestly show our Java gap), and a deliberately vulnerable LLM
  application. For each, an **expected-findings file** lists the documented flaws (file, approximate line, class).
  The harness runs the reviewer, matches findings to expected flaws, and reports **catch rate and false alarms per
  class and per project**. Results are committed (`benchmark-public.json`) and summarised on every report next to
  the in-house benchmark.
- **Tests:** the harness itself is tested on a small known project; results are reproducible (same commit, same
  result).
- **Done when:** results are published for every project in the set, and **every miss is either fixed or recorded
  as a known limit with the reason** (e.g. "business logic: needs Stage 2").
- **Depends on:** network access in CI to fetch the pinned projects. **Estimate:** 4–6 days (most of it is fixing
  what the harness reveals).
- **Risk:** expected-findings files are written by us from the projects' documentation; each is reviewed by a
  second person before results are trusted.

### 1.B.14 At least two independent checks for every risk class
- **What:** principle 2 made measurable.
- **How:** every check declares the risk classes it covers (injection, cross-site scripting, authentication,
  authorisation, secrets, vulnerable dependencies, malicious packages, configuration and containers, cryptography,
  data leaving the project, personal information, AI risks). The coverage section shows a matrix: class × checks,
  with how independent they are (a second rule set on the same engine is weaker than a second engine; the report
  says which). Candidates for second checks: Bandit (Python), OSV-Scanner and the package-manager audit
  (dependencies), Checkov (infrastructure and Dockerfiles, second to Trivy), gitleaks + detect-secrets (secrets,
  done). Where two checks disagree on the same code, the report shows both and the stricter counts.
- **Tests:** a test fails if any class has fewer than two checks without being listed as a known gap.
- **Done when:** every class has two independent checks, or a recorded reason why not and what covers it instead.
- **Estimate:** 2 days (plus the checks built in 1.D).

### 1.B.15 (new) Feedback and benchmark loop closed in CI
- **What:** every reported miss or false alarm must turn into a permanent test.
- **How:** a script converts a missed-issue or false-alarm record into a planted flaw or safe look-alike in the
  benchmark; CI fails until the rule passes it.
- **Done when:** the first five real feedback items have gone through the loop. **Estimate:** 1 day.

---

## 1.C Every policy, every review

All maps live in `policies/maps/*.yml` (section, title, duty in our own words, who it applies to, treatment:
code / evidence / notification / not a duty for TForge with the reason, and the check IDs). A verification script
checks every section number and title against the source PDF, like the ISO verification. Reports show a coverage
table per document, the same way as ISO.

### 1.C.4 POPIA in full
- **What:** every section of Act 4 of 2013 accounted for.
- **How:** extract all sections from the PDF; classify each: duties of a responsible party or operator (conditions
  for lawful processing s8–s25, special information s26–33, children s34–35, Information Officer s55, prior
  authorisation s57–58, direct marketing s69, automated decisions s71, transfers s72, and so on) are mapped as code,
  evidence or notification; sections about the Regulator, offences and procedure are listed as "not a duty for
  TForge" with a reason, so none is silently absent.
- **Tests:** the map has an entry for every section in the PDF (script check); numbers and titles match the text.
- **Done when:** the policy register shows POPIA **APPLIED**. **Estimate:** 3–4 days.

### 1.C.5 POPIA checks in code
Each check gets a planted flaw and a safe look-alike, and a confidence label.
- **s10 minimality / s26 special information:** data models and forms that collect special personal information
  (health, religion, race, biometrics, criminal record) or ID numbers when the profile says the project does not
  hold them → HIGH (undeclared processing).
- **s14 retention:** stores of personal information with no deletion or expiry job anywhere → MED, needs a human.
- **s18 openness:** an app that collects personal information with no privacy notice or link → MED, needs a human.
- **s23–25 access and correction:** no way for a user to see, correct or delete their data → MED, needs a human.
- **s69 direct marketing:** code that sends marketing email or SMS (bulk mail and SMS services) without a consent
  check and a stored consent record (time, method) → HIGH.
- **s71 automated decisions:** AI or scoring that approves, rejects, ranks or rates people with no human review
  step → HIGH, needs a human.
- **s72 transfers:** each outside service in "Where data goes" with where it processes data and whether a transfer
  basis is recorded (notification per service).
- **Estimate:** 4–5 days.

### 1.C.6 POPIA 2025 regulation amendments
- **How:** notifications updated (s22 breach reporting through the Regulator's eServices portal); the s69 check
  requires stored consent records, as the amended regulations do.
- **Tests and done when:** the notification and check appear on reports; sources cited. **Estimate:** 0.5 day.

### 1.C.7 EU AI Act Art 5 prohibited-practice screening
- **What:** before anything else, an AI project must show it does none of the banned practices.
- **How:** the profile gets the questions from your **ISO 42001 Prohibited Practice Screening Record** template,
  one per Art 5 practice (manipulative or deceptive techniques, exploiting vulnerabilities, social scoring,
  predicting crime from profiling, untargeted facial-image scraping, emotion recognition at work or school,
  biometric categorisation of sensitive traits, real-time remote biometric identification for law enforcement).
  Answers: yes / no / unsure. **Yes → BLOCKER; unsure → HIGH, needs a human; unanswered on an AI project → the
  result is Incomplete.** The code is cross-checked: face, emotion or biometric libraries contradicting a "no" →
  HIGH.
- **Tests:** each answer path; the contradiction check with a planted library.
- **Done when:** every AI project's report shows the completed screening. **Estimate:** 2 days.

### 1.C.8 EU AI Act risk classification and duties
- **How:** profile questions on the Annex III areas (biometrics, critical infrastructure, education, employment,
  essential services such as credit scoring, law enforcement, migration, justice) and Annex I products decide the
  class: prohibited / high-risk / transparency / minimal. For high-risk, every duty is listed with how it is
  covered: Art 9 risk management, 10 data governance, 11 technical documentation, 12 logs (checked in code),
  13 information for deployers, 14 human oversight (code check: a way to override or stop), 15 accuracy and
  robustness (code checks), 17 quality management, 26 deployer duties, 27 fundamental-rights impact assessment,
  72 post-market monitoring, 73 incident reporting; plus Art 4 AI literacy and Art 53–55 for general-purpose models.
  Application dates are shown per duty, checked against the Official Journal when the map is built (the omnibus
  changes to high-risk dates must be confirmed, not assumed).
- **Tests:** each class path; every article in the map exists in the PDF.
- **Done when:** the register shows the EU AI Act **APPLIED**. **Estimate:** 3–4 days.

### 1.C.9 Art 50 transparency in code
- **How:** chat and assistant interfaces must tell users they are dealing with AI (disclosure text near the
  component); generated images, audio or video must carry a label or provenance metadata. Missing → MED, needs a
  human.
- **Estimate:** 1–2 days.

### 1.C.10 NIST AI RMF in full
- **How:** extract every function (Govern, Map, Measure, Manage), category and subcategory from AI 100-1 (counts
  verified from the PDF, not assumed); map each to code / evidence / notification with the checks that support it.
- **Done when:** the register shows NIST AI RMF **APPLIED**. **Estimate:** 2–3 days.

### 1.C.11 Crosswalk links
- **How:** parse your NIST-to-ISO 42001 crosswalk; store links in `policies/maps/nist-iso42001.yml`. The crosswalk
  was written against the ISO 42001 draft (FDIS), so each link is checked against the final clause numbers and
  differences are recorded. Findings then show both references.
- **Estimate:** 1–2 days.

### 1.C.12 The five ISO 42001 templates as project checklists
- **How:** each template (AI policy; AI risk and impact assessment procedure; AI system impact assessment; AIMS
  scope; prohibited-practice screening) becomes a checklist per project: the items the template requires, who
  completed each, when, and where the record is kept. Shown on every report as **notifications** (organisational
  duties: never passed or failed). The screening template also feeds 1.C.7.
- **Estimate:** 2–3 days.

### 1.C.13 NIST SSDF (SP 800-218)
- **How:** add the final v1.1 text (public, free) to `policies/frameworks` with its fingerprint; map practices
  PO, PS, PW and RV, especially PW.7 (review code) and PW.8 (test executable code), to the tool's checks and
  evidence; note the v1.2 draft and update when it is final.
- **Estimate:** 1–2 days.

### 1.C.14 Every finding cites every document
- **How:** one mapping layer produces, for each finding, all related clauses across POPIA, the EU AI Act, ISO
  42001/27001/9001, NIST AI RMF and SSDF. Public texts are quoted word for word (short extracts stored in the maps);
  ISO by number and title only (copyright).
- **Tests:** every TForge rule maps to at least one clause in at least one document; quotes match the PDFs.
- **Estimate:** 2 days.

### 1.C.15 TForge policies
- **How:** when supplied, each "must" and "must not" becomes a check (code, evidence or notification) with the
  policy clause cited; the register shows TForge policies APPLIED.
- **Depends on:** the policies. **Estimate:** depends on their length (about 1 day per policy).

---

## 1.D Wider and deeper security

### 1.D.1 Opengrep engine and community rules
- **What:** the free Semgrep edition only sees inside one function; Opengrep (an open fork, LGPL) follows data
  between functions within a file.
- **How:** run Opengrep in place of Semgrep behind a switch; confirm all TForge rules behave identically on the
  benchmark first. Evaluate community rule sets for licence and quality: rules are only bundled if their licence
  allows TForge's use (including if TForge ever sells this tool; the Semgrep registry licence restricts some uses
  and needs checking), and only rules that pass the precision bar on 1.B.13 are switched on by default (the
  Google/Meta approach). Bundled offline, pinned by version.
- **Tests:** benchmark identical before and after the switch; public benchmark catch rate improves; no new false
  alarms on safe look-alikes.
- **Done when:** Opengrep is the default, and the rule set and its licences are documented.
- **Estimate:** 4–5 days. **Risk:** if Opengrep proves less mature, Semgrep stays as the fallback until it matches.

### 1.D.2 New TForge rules
- **What, for Python and JavaScript/TypeScript, each with a planted flaw and a safe look-alike:**
  SSRF (request data in outgoing URLs), path traversal (request data in file paths without normalising and
  checking), open redirect, unsafe file upload (no type or size checks, stored under the web root), unsafe
  deserialization (pickle, yaml.load, node-serialize), prototype pollution (merging request objects into objects),
  weak JWT settings (`alg: none`, no expiry, no audience check), cookie flags (no Secure / HttpOnly / SameSite on
  session cookies), missing CSRF protection on state-changing form routes, unsafe YAML loading.
- **Estimate:** 5–6 days.

### 1.D.3 Framework-aware login and permission checks
- **What:** an inventory of every route and whether it requires login, for Express, Hono, Fastify, Next.js,
  FastAPI, Flask and Django.
- **How:** per framework, recognise route definitions and protection mechanisms (global middleware such as
  `app.use(auth)`, `app.use('*', jwt())`, Fastify hooks, Next.js `middleware.ts` matchers, FastAPI
  `Depends(get_current_user)` on routes or routers, Flask `@login_required` and `before_request`, Django
  `@login_required`, `LoginRequiredMixin`, REST framework permission classes and defaults). Because protection is
  often set in another file, this is built as its own analysis in Python (reading the project's files and linking
  routes to middleware), not as single-file rules. Output: a route table (method, path, file, protected /
  unprotected / unknown). Unprotected sensitive routes → HIGH (BLOCKER for the profile's sensitive routes);
  unknown → needs a human.
- **Tests:** a small app per framework with protected, unprotected and globally protected routes.
- **Done when:** the route table appears in reports for all seven frameworks with correct status on the tests.
- **Estimate:** 6–8 days (the hardest step in Stage 1).

### 1.D.4 JavaScript package audit chosen by lock file
- **How:** `package-lock.json` → npm audit; `pnpm-lock.yaml` → pnpm audit; `yarn.lock` → yarn audit (version 1)
  or yarn npm audit (version 2+). Only package names and versions are sent to the npm registry (stated in the
  report). A project with no JavaScript shows **Not applicable**; a failed audit is NOT RUN and makes the result
  Incomplete. pnpm and yarn are added to the Docker image and installers.
- **Tests:** a fixture per package manager; offline failure produces Incomplete, never "passed".
- **Done when:** ATLAS shows "RAN (pnpm audit)". **Estimate:** 2 days.

### 1.D.5 OSV-Scanner, including malicious packages
- **How:** OSV-Scanner (Google, open source) with its offline database downloaded at build time, so reviews do
  not send anything; scans every lock file it supports. Malicious-package records (MAL- advisories from the OpenSSF
  repository) → BLOCKER. Results are matched with Trivy by package and version; where the two disagree, both are
  shown. The database date is printed on the report; withdrawn advisories disappear on the next update.
- **Tests:** planted known-malicious package names in a fixture lock file; agreement and disagreement cases.
- **Estimate:** 2–3 days.

### 1.D.6 Install scripts and CI configuration
- **How:** dependencies that run install scripts (from the lock file's markers) are listed (MED, needs a human).
  GitHub Actions: actions not pinned to a commit, `pull_request_target` misuse, untrusted event data in `run:`
  steps → HIGH (zizmor, an open-source Actions analyser, or our own rules after a licence check). Bitbucket
  Pipelines: unpinned pipes and images.
- **Estimate:** 2–3 days.

### 1.D.7 SBOM with every review
- **How:** Trivy writes a CycloneDX SBOM (every component, version and licence) as `review-sbom.cdx.json`,
  downloadable with the reports. No new tool.
- **Estimate:** 0.5 day.

### 1.D.8 Approved stack and build structure
- **How:** a TForge stack file lists the required versions with their support dates: **the latest LTS release of
  Node.js and the latest stable Python** (product owner: "the latest version"). Older but supported → MED; out of
  support → HIGH; not declared → MED. Versions are read from `package.json` engines, `.nvmrc`, `.node-version`,
  Volta, Dockerfile base images, CI configuration, `pyproject.toml` and `.python-version`. The stack file carries
  the date it was last checked; if older than 90 days, the report warns. Build structure checks: lock file present
  and matching the package manager, package manager version pinned, TypeScript strict mode, lint and tests run in
  CI, Dockerfile practice (pinned base image, non-root, health check, multi-stage).
- **Open question for the product owner:** "latest" means the latest **LTS** (recommended for products) or the
  latest **Current** release.
- **Estimate:** 2–3 days.

### 1.D.9 Secure-by-Design rules
- **How:** default or shared credentials (admin/admin, changeme, seed passwords, defaults in compose files) →
  HIGH. Admin areas without multi-factor login (no TOTP or WebAuthn library or flow) → MED, HIGH if internet-facing.
  A "free of" list per vulnerability class is shown only where at least two checks agree there are no instances.
- **Estimate:** 2 days.

### 1.D.10 Automatic threat model
- **What:** Amazon and Microsoft require a threat model before the security review.
- **How:** built from the route inventory (1.D.3), data flows, outside services, data stores, login mechanisms and
  the profile: entry points, trust boundaries, assets, and a STRIDE table (spoofing, tampering, repudiation,
  information disclosure, denial of service, elevation of privilege) per entry point, each threat linked to the
  checks that cover it, and uncovered threats listed. A data-flow diagram is drawn. The owner confirms or corrects
  it on the project page; the confirmed version is stored and re-checked on every review. New projects cannot pass
  without a confirmed model. Export in the open Threat Composer format for teams that use it.
- **Estimate:** 5–6 days.

### 1.D.11 Supply-chain checks for repository links
- **How:** for repository links, checks in the style of the OpenSSF Scorecard that work on both GitHub and
  Bitbucket from the clone: pinned dependencies and build steps, tests and security checks in CI, a dependency
  update tool configured, a security policy file, licence, signed release tags; branch protection through the
  provider's API when a token allows it.
- **Estimate:** 2–3 days.

---

## 1.E AI applications under review (rules, not AI)

### 1.E.1 OWASP LLM Top 10 (2026) and Agentic Top 10 rules
- **How, for the main AI SDKs (Anthropic, OpenAI, LangChain, LlamaIndex, Vercel AI SDK) and MCP:**
  secrets or internal addresses in system prompts; tools or functions given to a model that run commands, read
  files or call the network without an allow-list or human approval (excessive agency); model output reaching SQL,
  shell, HTML or `eval` (extending the existing rules); AI endpoints with no token limit, rate limit or timeout
  (unbounded consumption); AI keys in browser code (`NEXT_PUBLIC_*`, `VITE_*`); MCP servers started with unpinned
  packages; prompts and replies logged with personal information; vector-store queries without a tenant filter
  (needs a human). Each with a planted flaw and safe look-alike, mapped to the OWASP item.
- **Estimate:** 5–6 days.

### 1.E.2 Personal data and secrets traced into prompts and outside services
- **How:** data-flow rules with personal-data fields and request bodies as sources and AI calls, analytics,
  error trackers (including Sentry's "send personal data" setting), telemetry and outgoing requests as sinks.
  The report states that tracing stops at file boundaries where it does.
- **Estimate:** 3–4 days.

### 1.E.3 Notes for reviewers checked against the settings
- **How:** provider, model and service names and statements such as "no AI" or "Anthropic only" in the notes are
  compared with the approved lists and with what the code actually does; contradictions → MED on the profile.
- **Estimate:** 1 day.

### 1.E.4 "OpenRouter, Anthropic models only"
- **How:** the profile can approve a broker with an upstream restriction. The code is then checked: every model
  passed to OpenRouter starts with `anthropic/`, and provider routing restricts to Anthropic with fallbacks off;
  otherwise HIGH.
- **Estimate:** 1 day.

---

## 1.F Live testing (test copies only, with written permission)

### 1.F.1 Jailbreak and prompt-injection testing
- **How:** garak (NVIDIA, Apache-2.0) and/or promptfoo (MIT; now owned by OpenAI, which is noted for supplier
  review) run against a test deployment's AI endpoint: prompt injection, jailbreaks, system-prompt extraction,
  personal-data leakage, excessive agency. Results become findings with the prompt and reply (redacted) as
  evidence. Never against production; cost of the test prompts approved beforehand.
- **Estimate:** 3–4 days once an environment exists.

### 1.F.2 OWASP ZAP scan
- **How:** ZAP's Docker image runs a baseline scan, then an authenticated scan of the test copy (a test user
  provided by the team); findings imported with evidence.
- **Estimate:** 2–3 days.

### 1.F.3 Fuzz testing of input handlers
- **How:** functions that parse untrusted input (from the route inventory) get fuzz harnesses: Atheris for
  Python, Jazzer.js for JavaScript; time-boxed runs; any crash becomes a finding with the input that caused it.
- **Estimate:** 3–4 days.

### 1.F.4 The Code Reviewer assessed like a product
- **How:** OWASP ASVS 5.0 Level 2 self-assessment of the web app (each requirement: met, with evidence; or a fix);
  a threat model of the tool itself (1.D.10 applied to itself); report retention with automatic deletion after a
  period the product owner sets; ZAP scan of the tool's own web app.
- **Open question:** how long reviews and reports are kept.
- **Estimate:** 4–5 days.

---

## 1.G Stage 1 exit gate

How each criterion is measured (numbers proposed; the product owner confirms them):
- **1.G.1** In-house benchmark 100% caught, 0 false alarms; public benchmark (1.B.13) published with every miss
  fixed or recorded as a known limit.
- **1.G.2** At least 20 real reviews with senior feedback, across at least 5 projects and both main languages.
- **1.G.3** No HIGH or BLOCKER issue reported through "Missed issue" that the tool should have found, without a
  fix shipped for it.
- **1.G.4** Real-world false alarms below 10% for every rule with at least 10 judged findings.
- **1.G.5** Every document in the policy register shows APPLIED (TForge policies once supplied).
- **1.G.6** A written sign-off by the product owner and management, recorded in the repository.
