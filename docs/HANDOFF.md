# Code Reviewer: handoff document

Written 2026-12-01 to hand this project to another Claude account. Read this first, then `docs/roadmap.md`,
then `docs/plan/stage-1.md`. The complete conversation that produced the project (642 messages, 24 Nov – 1 Dec 2026)
is in a separate file the product owner keeps: `code-reviewer-full-conversation.md`.

---

## 1. What this is

**Code Reviewer** is TForge's own code-review system. It checks a code base (a zip, a repository link or a
folder) and produces two outputs: a **plain-English summary** for managers and owners, and a **technical report**
with the code and fixes for developers. It checks for:

- security holes and weak points an attacker could use (injection, missing login checks, unsafe settings, secrets
  in code, vulnerable libraries, containers);
- sensitive data leaving the project (every outside service the code talks to, personal information in logs,
  telemetry, AI providers);
- AI-specific risks (prompt injection, AI output executed, unapproved AI providers and models, jailbreak weak points);
- compliance: **POPIA**, the **EU AI Act**, **ISO/IEC 42001, 27001 and 9001** (applied in full: every clause and
  Annex A control is mapped), NIST AI RMF and other frameworks (being completed: see roadmap 1.C).

It is built for **TForge projects**: each project has a profile (stage new/existing, who can reach it, what personal
data it holds, approved AI providers/models/services, sensitive routes, strictness, notes) that changes what is
checked and how serious each finding is.

**People:** the product owner is Shaun (TForge). His manager (Stef) and senior developers sign off code today. Stef
supplied the official ISO texts (not stored in the repository: copyright).

## 2. The goal (in the product owner's words, condensed)

> This review decides whether code we may build products on, sell or release is correct and safe. Its output is
> critical. It must be world class, on par with or better than the best software companies and code-checking
> products. Results must be correct, with no mistakes, no assumptions, nothing left out or overlooked. We will not
> rush; this will take time and must be done properly.

Long-term stages (set by the product owner; details in `docs/roadmap.md`):

| Stage | What the tool does |
|---|---|
| **1 (now)** | Automated review with its own rules and open-source scanners, **no AI**. Seniors give feedback; the tool improves. |
| 2 | AI joins the review, **only after** masking of TForge IP (code details) is built and proven. Raw IP must never reach an LLM. |
| 3–4 | The tool is trusted to do the final review; people spot-check. |
| 5 | AI proposes fixes for what it finds, only once trust is complete ("200% trust"). |

**A stage moves on only when every step is done, tested, reviewed and its exit gate is signed off (principle 8).**

## 3. Non-negotiable rules set by the product owner

1. **No assumptions.** If the tool cannot prove something is safe, it does not call it safe. Never rate a finding
   lower because it is "probably fine". (Learned the hard way: see 0.9.1 → 0.9.3 in section 7.)
2. **No single check is trusted alone.** Layered checks; where two disagree, the stricter counts.
3. **Every review runs twice** on the same code and the results are compared (built in 0.9.6). Any difference makes
   the result Incomplete and keeps every finding from both runs.
4. **Use ALL the policy documents given** on every review (POPIA, EU AI Act, ISO 42001/27001/9001, NIST AI RMF,
   NIST→ISO 42001 crosswalk, the five ISO 42001 templates; TForge policies when supplied). Refer to the actual
   documents, never assume. A document added without being mapped fails the build.
5. **Organisational duties** (Information Officer, contracts, policies, training...) are **notifications**: never
   shown as passed or failed, because they are not about the code.
6. **Strict by default:** the gate fails at MEDIUM unless the project owner deliberately chooses "standard".
7. **TForge IP never leaves unprotected.** Nothing may be sent to an LLM until Stage 2 masking is built and proven.
   The AI review is locked in code (`CODE_REVIEWER_STAGE2_AI=enabled` is reserved for Stage 2).
8. **Testing uses purpose-built test applications only.** Never use the product owner's current projects (ATLAS,
   AEGIS, finance automation...) for testing. Claude creates **pairs** of complex, realistic test apps: a **bad**
   version with planted flaws (all must be caught at the right severity) and a **good** version with all fixed (the
   tool must report nothing at MEDIUM or above), each with an answer key.
9. **Free tools first.** No paid hosting or paid tools. (GitHub Actions stopped: see section 9.)
10. **Process for every improvement:** assess the current state → research how the best companies/tools do it →
    plan → review the plan → improve it → present for approval → build. Every step tested, recorded in
    CHANGELOG.md with its roadmap step ID, and ticked in `docs/roadmap.md` in the same change.
11. **South African time** (SAST) everywhere.
12. Testing happens **only on the product owner's PC** (Windows, Docker Desktop). Never on the ATLAS server.

## 4. How the product owner works (communication)

- Uses Windows PowerShell and Docker Desktop; works from screenshots and pasted output.
- Wants **plain English**, no jargon ("harness", "targets" confused him: explain or avoid).
- Wants **honesty**: say plainly what is not done or not possible. He reacts strongly to overstated results and to
  findings being downgraded on assumptions.
- Give commands as separate PowerShell code blocks, each copyable on its own.
- He merges pull requests himself on GitHub, then rebuilds Docker with the four commands in section 6.
- A Stop hook in Claude's environment repeatedly complains about "Unverified" commits. Those are **GitHub's own
  signed merge commits** for merged PRs already in `main`; they must **not** be rewritten. Claude's own commits use
  `noreply@anthropic.com`.

## 5. Where everything is

- **Repository:** `https://github.com/ownhouseshaun/code-reviewer-tool` (private). `main` is at **v0.9.6**
  (merge of PR #15). PRs #1–#15 are all merged. Claude's working branch was `claude/epic-hawking-fdjr5x`.
  A move to **Bitbucket** is planned (roadmap 1.A.10; see section 9).
- **On the product owner's PC:** clone at `$HOME\code-reviewer-tool`; Docker image `code-reviewer`; web app container
  `code-reviewer-web` on `http://localhost:8600` with data volume `cr-data`; admin user `shaun`.
- **Key documents in the repo:**
  - `docs/roadmap.md`: principles, stages, every step numbered with status (`[x]` done with version, `[ ]` to do,
    `[~]` in progress, `[!]` blocked with what it waits for). Tests enforce its structure.
  - `docs/plan/stage-1.md`, `stage-2.md`, `stage-3-5.md`: for every open step, what/how/tests/done when/depends
    on/risks/estimate. A test fails if an open step has no plan section.
  - `CHANGELOG.md`: every version with the reason. `README.md`, `docs/apps.md` (running the apps, tokens, Docker),
    `docs/profile.md` (project profile fields), `docs/extending.md`.
  - `policies/`: POPIA, EU AI Act (consolidated 27 Jul 2026), NIST AI RMF 1.0, NIST→ISO 42001 crosswalk, an
    unofficial ISO 42001 guide (reference only), five ISO 42001 templates; `tforge/` is empty (policies not yet
    supplied). ISO 42001/27001/9001 texts are **not** stored (copyright); their mapping is in `standards.py`.
  - `tests/fixtures/claims_portal/`: **test pair 1** (bad, good, `ANSWER-KEY.md`).

## 6. How to run it

**Product owner's PC (PowerShell), after each merge:**

    cd "$HOME\code-reviewer-tool"; git pull
    docker build -t code-reviewer .
    docker rm -f code-reviewer-web
    docker run -d --name code-reviewer-web -p 127.0.0.1:8600:8600 -v cr-data:/data --entrypoint code-reviewer-web code-reviewer serve --host 0.0.0.0 --data /data

(The build takes about 15 minutes. Add `-e CODE_REVIEWER_SECRET_KEY=<long random value>` to enable saved
repository tokens in Settings.)

**Command version on a zip:**

    docker run --rm -v "$HOME\Downloads:/in:ro" -v "$HOME\cr-reports:/out" code-reviewer /in/<file>.zip --out /out/<name> --no-ai

**Development (Linux):** `uv sync --frozen -p 3.14 --extra dev`, then `pytest` (136 passed, 1 skipped at v0.9.6;
`tests/conftest.py` runs reviews once for speed). Self-review: `code-reviewer . --out <dir> --no-ai` (must stay
"0 critical, 0 high, 0 medium"). Benchmark: `python -m code_reviewer.benchmark --write` (must stay 28 of 28 caught,
0 false alarms). Lock file: `uv lock -p 3.14` after version bumps.

## 7. What has been built (versions)

Three versions on one engine (`src/code_reviewer/engine.py`): the **command** (`code-reviewer`), the **installed
app** (pywebview; Windows build blocked by SentinelOne, see section 9) and the **web app** (FastAPI, logins,
CSRF, audit log, no scripts in pages). Checks: Semgrep with 28 TForge rules (`rules/semgrep/`), Bandit, gitleaks +
detect-secrets, pip-audit, npm audit, Trivy, project hygiene, data flows (every outside service), good practices,
project profile, consistency check. Optional AI review (locked).

| Version | What changed |
|---|---|
| 0.7.0–0.7.1 | First complete system; fixes from the first ATLAS review (fewer false alarms, no duplicates) |
| 0.8.0–0.8.1 | Profile drives the review; delete projects/reviews; SAST time; private repo links; placeholder tokens ignored |
| 0.8.2 | Graded result (Blocked / Not ready yet / Incomplete / Ready) instead of PASS/FAIL |
| 0.8.3 | Windows zips fixed; pip-audit reads pyproject and lock files; `uv.lock`; fixed vulnerable Semgrep dependencies |
| 0.8.4 | Command shows progress and reviews zips directly (Docker on Windows was very slow with shared folders) |
| 0.8.5 | Only real approval findings described as "not approved" |
| 0.9.0 | **Phase 1:** stable counts (analysis time limits are coverage notes), coverage section, accuracy benchmark (planted flaw + safe look-alike per rule), reports name the code, wrong-project warning, re-run kept code (encrypted, 1 hour), private-repo token field with "?" help, encrypted saved tokens, Ctrl+C handled |
| 0.9.1 | SQL rule split; public URLs no longer redacted |
| 0.9.2 | Organisational duties as notifications; policy register with file fingerprints on every report; ISO mapping re-verified against the official texts |
| 0.9.3 | Column names built into SQL are HIGH (cannot be proven safe); strict gate is the default |
| 0.9.4 | Roadmap and principles; AI review locked until Stage 2 |
| 0.9.5 | Structured roadmap with numbered steps; detailed plans; AI wording in the profile |
| 0.9.6 | **Every review runs twice and the results are compared**; test pair 1; verification workstream 1.V |

Roadmap status at v0.9.6: 19 steps done, 1 in progress, 2 blocked, 69 to do (Stages 1–5).

## 8. Where things stand right now (start here)

**Current workstream: 1.V Verification, before any further features.**

- **1.V.1 Test pair 1 (Claims Portal)** is built: `tests/fixtures/claims_portal/` (bad: 40 planted flaws; good: all
  fixed; `ANSWER-KEY.md`). Baseline in Claude's environment (no Trivy there): bad 26 of 40 caught fully, 1 partly,
  3 rated too low, 10 missed; good: 1 false alarm. The zips and answer key were sent to the product owner.
- **The product owner's own run on v0.9.6 (30 Nov, project "Code test", profile probably not set as instructed):**
  bad = Blocked, 11 critical, 24 high, 13 medium, 9 low; good = Not ready yet, 2 medium ("1 unsafe settings, 1
  personal information handling"). Both reviews: "Consistency check: both runs identical". **Claude asked him to
  upload the JSON of both reviews and a screenshot of the "Code test" profile** to score them exactly; not yet
  received.
- **Next step, 1.V.2: fix what test pair 1 found** (do this first, with tests, then re-record the answer key):
  - **F1 (false alarm):** `TF-PII-IN-LOGS` treats AI token counts (`reply.usage.input_tokens`) as credentials.
  - **D1 (flaw hidden):** Semgrep findings are de-duplicated by `(rule, file, line // 10)` in
    `scanners/static.py`; two unprotected admin routes 5 lines apart became one. Merge only overlapping code.
  - **D2 (too low):** `pickle.loads`, unsafe `yaml.load` and `shell=True` with request data are critical (RCE);
    Bandit rates them medium/high. Add TForge data-flow rules.
  - **D3 (counted twice):** one login-enumeration flaw gives two findings.
  - **D4 (missed):** personal data passed through a call (`body.get('phone')`) in log lines.
  - **D5 (new, from his run):** **npm is not installed in the Docker image**, so `npm-audit` never runs in the web
    app or Docker command (Trivy still checks JS libraries, but that is one check, not two).
  - **D6 (new):** a check that applies to the project but cannot run (tool missing) shows a quiet "NOT RUN"; it must
    make the result **Incomplete**.
  - Also identify the good version's second medium ("unsafe settings", probably from Trivy) from his JSON: a false
    alarm in the tool, or something to fix in the good version.
- Then **1.V.3** (four more test pairs: TypeScript/Next.js, Django, an AI agent with tools/MCP, a Go or Java service),
  **1.V.4** (compare with free tools — Semgrep public rules, CodeQL on open-source code only, SonarQube Community,
  Bandit, njsscan, dependency and secret scanners — and public benchmarks with known answers: OWASP Benchmark for
  Python, OpenSSF CVE Benchmark), **1.V.5** (every test pair re-run automatically on every change).
- After 1.V: the rest of Stage 1 in the agreed order: build (1.B trust, 1.C every policy, 1.D deeper security,
  1.E AI applications) → verify against public benchmarks → people (senior feedback, live testing, IT).

**Honest limits (the product owner was told):** Stage 1 is not yet world class. Gaps: Semgrep free edition sees one
function at a time; only Python/JS/TS rules; no SSRF/path traversal/deserialization/JWT rules yet; no
framework-aware login checks; no malicious-package detection; no threat model; no real-world accuracy feedback;
policies only partly applied (POPIA 7 sections, EU AI Act 3 articles, NIST none); no live testing. Business logic
("can customer A see customer B's records") cannot be judged reliably without AI: senior review covers it until
Stage 2. No tool finds 100% of flaws; the promise is that everything the report says is true, accuracy is measured
and published, and every gap is fixed or stated.

## 9. Open decisions and blockers (waiting on the product owner)

1. **Hosting / CI (urgent):** GitHub Actions stopped running ("recent account payments have failed or your spending
   limit needs to be increased"); the private repo likely used up the 2,000 free minutes, partly because CI ran on
   both push and pull request plus a 15–20 minute Docker build per push. The product owner will not pay for hosting.
   **Recommended:** move to **Bitbucket** (TForge's standard, free up to 5 users) with a **free self-hosted runner**
   (a Docker container on his PC or an office server; self-hosted builds do not use minutes), and make CI lean (run
   once per change; build the Docker image only on merge to `main`). Needs from him: a Bitbucket workspace and
   private repo, a machine with Docker for the runner, and a repository access token for Claude (entered through a
   secure form, never in chat). **Not yet confirmed.** PR #15 was merged without CI (local verification only).
2. **1.D.8:** does "latest version" of Node.js/Python mean the latest **LTS** (recommended) or latest **Current**?
3. **1.F.4:** how long reviews and reports are kept before automatic deletion.
4. **1.G:** confirm or change the Stage 1 exit-gate numbers (e.g. 20 real reviews with senior feedback, under 10%
   false alarms per rule).
5. **1.A.9 (blocked):** the installed Windows app is blocked by SentinelOne; needs IT to choose code signing or
   allow-listing.
6. **1.C.15 (blocked):** TForge's AI, privacy, information security and acceptable-use policies are not supplied yet.
7. **Live testing (1.F):** needs a test environment and written permission; seniors' time for feedback (1.B.10,
   1.G).
8. Projects in his web app that were saved before 0.9.3 may still say "standard" gate; he was asked to switch them
   to "Strict".

## 10. History worth knowing (so mistakes are not repeated)

- **Do not use ATLAS or other TForge projects for testing** (rule since 30 Nov). Earlier, ATLAS (a DeepSeek-based
  AI harness) and AEGIS were reviewed through zips; findings there were real (e.g. ATLAS: a key in a test file,
  proxy-addr CRITICAL; AEGIS: 7 critical, mostly unprotected routes and SQL injection).
- **0.9.1 mistake:** "column names built into SQL with parameterised values" was downgraded from critical to medium
  because it was probably safe. The product owner rejected that: the tool cannot prove it, so it is HIGH (0.9.3).
  Likewise, suggestions to hide notes in strict test mode were withdrawn.
- **Counts must not change between runs:** analysis time limits once counted as medium issues and varied with machine
  load; now they are coverage notes, and the double run proves stability.
- **The KAT-928 WIG** (Friday 27 Nov 2026: build the three versions and test the web version) is complete and closed
  by the product owner (web and command versions recorded on AEGIS; the installed app blocked by SentinelOne).
- The product owner prefers that Claude **never suggests anything is done until it is tested**, and that numbers
  quoted to him are exact (an earlier message said 27 roadmap steps were done; the file shows 19).

## 11. First actions for the next Claude session

1. Read this file, `docs/roadmap.md` and `docs/plan/stage-1.md`; skim `CHANGELOG.md`.
2. Clone the repository (or the Bitbucket copy once moved), `uv sync --frozen -p 3.14 --extra dev`, run `pytest`,
   the self-review and the benchmark to confirm the starting point (136 passed, 1 skipped; self-review clean;
   28 of 28, 0 false alarms).
3. Ask the product owner for: the JSON of his two "Code test" reviews and the profile screenshot (section 8); his
   decision on hosting (section 9.1).
4. Start **1.V.2** (fix F1, D1–D6) with tests, re-run test pair 1, update `ANSWER-KEY.md`, tick the roadmap step,
   and present the result to him before moving on.
