# Changelog

## 0.9.24 (2026-12-08)
- **The project brief is now about the software being built and how it will be delivered (1.A.12).** It asked too
  many compliance questions that did not apply and said nothing about the timeline. The brief now follows how
  software teams start a project (the Inception Deck, product requirements and design docs, MoSCoW with T-shirt
  sizes, capacity planning, DORA and the Twelve-Factor App), with the security, privacy and AI questions asked only
  where they apply:
  - new questions: the kind of software (web app, mobile app, API, internal tool, platform, AI agent, data, desktop,
    library, website), how it is done today, why build rather than buy, the main user journeys (each becomes an
    end-to-end test), should-have features, feature sizes (S, M, L, XL), each person's role and hours a week, start
    and target dates, how fixed the date is, what gives first, dependencies and risks, where data is kept, and how it
    will be built (sprints or flow, code review, branching, tests, releases);
  - only the questions that apply are shown, and follow-ups appear after saving: POPIA questions only with
    information about people (company confidential information is a separate option and is not personal), the EU AI
    Act high-risk and prohibited lists only when the AI decides about or analyses people. Answers to questions that
    stop applying are kept, not wiped;
  - "Types of user and what each can do" replaces "Roles", with examples, and is asked only when people sign in;
  - a **dated timeline**: phases (agree the brief, design, foundation, build, harden, 20% contingency, launch, settle
    in) worked out from the feature sizes and the team's building hours at a 0.7 focus factor, with a sprint-by-sprint
    plan. AI coding assistants are noted but not counted as people. It is checked against the target date; when the
    must-haves do not fit, the advice says by how many weeks and what would make them fit (move about N
    developer-days of features, add about N hours a week, or move the date), following the trade-off chosen;
  - new advice: must-haves above 60% of the listed work, one developer (bus factor), no hours given, a fixed date
    where the date is what gives, a start after the target, manual testing only, reviewing only large changes,
    GitFlow with continuous releases, confidential information with AI;
  - the plan now has 16 sections: summary, problem and goals, users and journeys with the access matrix, scope with
    sizes, timeline and sprint plan, team and ways of working (Definition of Ready and Done), architecture for the
    kind of software (for example OWASP MASVS and app-store review for mobile, OpenAPI contract-first for APIs, an
    evaluation set for AI agents), engineering standards for the languages chosen (CI stages, test pyramid, semantic
    versioning, dependency updates, DORA measures), security, privacy, AI, quality targets with suggested values, a
    risk register, a checklist for every phase, the open questions and how the Code Reviewer checks the project.
  Briefs saved with 0.9.22 or 0.9.23 still open and give a plan; the questions that no longer exist are ignored.
- **Tool caches are no longer reviewed.** A `.ruff_cache` folder (made when a developer runs Ruff) holds a fixed
  32-character signature that was reported as a committed secret (BLOCKER). It is now skipped like `.pytest_cache`
  and `.mypy_cache`, and listed in the report under the folders left out. The same text anywhere else is still
  reported.

## 0.9.23 (2026-12-08)
- **The Docker build no longer downloads anything from Debian's servers.** On some networks those servers are slow or
  unreachable, and the build sat at the git install step for over an hour. git now comes from Debian's official
  `buildpack-deps:trixie-scm` image on Docker Hub, the same place as the Python base image and the other tools: the
  same Debian release and git version apt installed (2.47.3), with the libraries git needs for https repository
  links. The base image's own libraries are never replaced. The build checks every git program before finishing,
  so a missing or outdated library stops it with the library's name instead of producing an image whose git fails
  later. The CI image build now also fetches from a public https repository with the image's git. A clean build
  took 1.5 minutes in testing.

## 0.9.22 (2026-12-08)
- **New projects start with a project brief (1.A.12).** Adding a project now asks "Is this a new or an existing
  project?". An existing project opens on "Review the code" as before. A new project, with no code yet, opens on a
  project brief: what it is and for whom, the problem and measurable goals, users, roles and sign-in, the first
  release's features, the information it holds, AI use, outside services, hosting, quality targets, sector rules and
  who runs it after launch. The questions follow how established teams start a product (product requirements
  documents, Amazon's PR/FAQ, the Microsoft SDL requirements phase, NIST SSDF PO.1, OWASP SAMM, ISO/IEC 27001 A.5.8)
  and the law (POPIA's conditions and impact assessment, the EU AI Act's prohibited and high-risk uses, ISO/IEC
  42001/42005). Questions that only apply to some projects become essential when the answers show they do (personal
  information brings purpose, sources, retention, marketing consent and automated decisions; children bring consent;
  sending personal information abroad, including to an AI provider, brings the s72 basis). From the answers, by
  fixed rules and without AI (project plans are TForge IP):
  - advice on what is missing, contradictory or too thin to plan from, and on decisions needed before design
    (special information, transfers abroad and s57 prior authorisation, prohibited AI practices, which stop the
    project, and high-risk AI, sector rules);
  - a product and development plan, as a page or a Markdown download: access-control matrix, scope, privacy duties,
    AI controls, security requirements, quality targets, a phased roadmap and the open questions;
  - the project profile filled in (owner, description, exposure, users, information held, regions, AI providers and
    models, outside services). On a new project these settings come only from the brief, so the two can't disagree.
    An unanswered question leaves the stricter default in place, so an unfinished brief never makes reviews more
    lenient.
- **The Stage setting is removed from the profile.** The stage is set by the new-or-existing question and can't be
  changed later. Projects added before 0.9.22 keep the stage they had.
- **Security fix: an uploaded zip could make the server run a command.** A zip holding a `.git` folder brings its
  own git settings, and git obeyed them while the secrets scan read the history (for example a "textconv" diff
  filter). Git now runs on reviewed code with those settings overridden and the machine's own git settings ignored,
  and history is read with `--no-textconv --no-ext-diff --no-show-signature`. A `.git` that points at another folder
  (a link, `commondir`, an alternates file) is not followed, so another repository on the server can't be scanned
  into a report; the report says the history was not scanned and why. A repository owned by another user (a folder
  mounted into the Docker image, as Docker Desktop on Windows shows it) is now read instead of refused, which had
  made such reviews Incomplete. When gitleaks can't run, the report says why instead of "file not found".
- **The Docker build no longer hangs.** Trivy, gitleaks and Node.js are copied from their official images on Docker
  Hub instead of being downloaded from GitHub, and npm no longer comes with several hundred Debian packages; only git
  is installed from Debian, with a 30-second time limit and 5 retries. Trivy's database download has a time limit
  and 3 tries. A stalled connection now stops the build with a message. (A clean build took 1.5 minutes in testing.)
- Names typed into the profile or the brief can't break the profile file (a name with `:` or `]` is quoted).

## 0.9.21 (2026-12-07)
- **Test pair 1 (Claims Portal) was missing two of its 40 planted flaws.** The committed `.env` (#1) and its three
  secrets (#2) were never in the repository, because the repository's own `.gitignore` kept the file out, so every
  zip built from the repository silently tested 38 flaws. The file is restored (fake values) and allowed explicitly.
- **Machine-checked answer keys.** Each test pair now has `expected-bad.json`: every planted flaw with the rule, file,
  line and lowest acceptable severity that counts as catching it. `scripts/score_pair.py` scores any review against it,
  so "40 of 40" is checked by a program instead of by eye. The web app is now verified end to end (the Docker image,
  driven over HTTP like a browser) before a release is handed over.
- Bandit findings say what they mean and how to fix them, instead of only a CWE number. For an MD5 or SHA-1 password
  hash, Bandit's own title suggests `usedforsecurity=False`, which only silences the warning; the advice now says to
  use bcrypt or argon2.
- Committed-secret findings show the setting's name with the value hidden (`AWS_ACCESS_KEY_ID = [REDACTED:SECRET]
  (22 characters)`), instead of a bare "REDACTED" or the first characters of the line. Anything that could itself be
  part of a credential (`AKIA...`, `ghp_...`) is hidden completely. (Secret findings get new fingerprints as a result.)
- When the profile says the project uses no AI, the report no longer says "ai.approved_providers is empty, so that
  check is off": the stricter check (any AI provider in the code is flagged) is the one that applies.
- The ISO coverage counts add up: items that do not apply to the project (AI logging in a project without AI) are
  counted as "not applicable" in both reports, instead of missing from the technical report's totals and counted as
  "checked and clear" in the summary.
- **Found by the end-to-end run of the web app:**
  - Library-vulnerability findings (Trivy, pip-audit, npm audit) and Trivy's Dockerfile findings ("Image user should
    not be 'root'") now say what they mean, with the most serious advisory in its own words; before, they had a fix
    but no explanation. npm audit findings name the installed version ("tinypool 0.8.4: known vulnerabilities
    (affected versions <=2.1.1)") and say when a package is flagged only because of one it depends on.
  - Bank account numbers in quoted code (`"bank_account": "62004518872"`, `accountNumber`, `iban`) are hidden in the
    reports like ID numbers and email addresses already were. The name decides, so order numbers are left alone. The
    same rule protects code sent to the AI review when Stage 2 is enabled. (Findings whose evidence held a bank
    account number get new fingerprints.)
  - "Worth improving" no longer tells the owner to add what the code already does in Go, Django or React:
    `os.Getenv`, `go.sum`, `db.QueryRowContext(ctx, "... $1")`, `requireLogin`, Django forms and serializers,
    `Depends(auth.current_user)`, a "login failed" log line, and React's own escaping (when nothing switches it off)
    all count. The ISO 27001 table followed the same mistake ("gap" for A.8.15 Logging on code that logs failed
    logins). The good test versions now get only suggestions that are true.
  - One licence finding per library: sharp's LGPL image library was reported 14 times, once per operating system
    build; it is now one finding listing the builds.
  - Test pair 5 (LoanDesk) answer key: `lib/pq` 1.2.0 has no published vulnerability (checked in the GitHub and Go
    vulnerability databases), so it is no longer listed as a planted flaw that must be reported.

## 0.9.20 (2026-12-07)
- **Trivy failed in the web app ("permission denied") once its vulnerability database was a day old.** The image
  ships the database in a folder the app's user may not change, so Trivy could not update it. Trivy now works on a
  writable copy and keeps it current. When it cannot update (no internet), it uses the copy it has and the report
  says how old it is; a copy older than 7 days is not trusted, and the check is reported as failed instead of clean.
- Every report now names an uploaded zip with the start of its SHA-256 fingerprint, so anyone can confirm which
  file was reviewed (PowerShell: `Get-FileHash file.zip`).

## 0.9.19 (2026-12-04)
- **Report fixes found by re-running all five test pairs in the web app (0.9.18):**
  - "What is working well" no longer says "Nothing found for: known security holes in Python libraries" when
    pip-audit's findings are listed under Trivy's, and no longer lists the consistency check or a raw scanner name
    ("agent-tools").
  - Upgrade advice never names a version that does not exist ("Upgrade node-serialize to <0.0.0"). When no fix is
    published it says so (node-serialize, `dgrijalva/jwt-go`); when only some vulnerabilities are fixed it says how
    many; a Go development snapshot (`0.58.1-0.2026...-2f1f...`) is explained as a commit, not a release.
  - npm audit findings use npm's own fix information ("Upgrade vitest to 1.6.1 (it brings in a fixed tinypool)")
    and list the advisories, instead of generic advice.
  - Go module versions such as `v0.0.0-20200622213623-75b288015ac9` were shown as `[REDACTED:CARD]`. Card numbers
    are now hidden only when they pass the card checksum (Luhn), Go module versions are left alone, and the space
    after a hidden card number is kept.
- Web results (0.9.18): every bad version caught **40 of 40** (Claims Portal, PayDesk, ExpenseDesk, AgentDesk,
  LoanDesk); PayDesk and ExpenseDesk good versions clean. The AgentDesk and LoanDesk good runs used older copies of
  those test apps, and what the tool reported on them was correct for those copies; the current copies are clean
  on the command line.

## 0.9.18 (2026-12-04)
- **Whose record is it? (the "business logic" gaps).** The route check now looks at what each handler does with
  records. A handler that reads or changes a record by an ID the caller chose, or lists records, and never ties
  them to the logged-in user (no owner filter in the query, no comparison with the user) is reported (IDOR): the
  review cannot prove another rule stops it. Routes with a staff or admin role check are exempt. Also reported:
  approvals that never compare the approver with the record's owner (self-approval); whose data to use taken from
  the request body (`body["customer_id"]`, `{ employeeId } = await req.json()`) instead of the login; REST framework
  views with `queryset = Model.objects.all()` and no `get_queryset`; one module-level conversation memory shared by
  every user of an AI assistant.
- **Personal data sent to outside services (1.E.2):** ID numbers, bank account numbers, passports and salaries in
  SMS, email, chat or webhook calls (Python, JavaScript/TypeScript, Go).
- Role checks are recognised in helpers named for rights (`need_delete_rights`, `requireAdmin`) that refuse with
  403, which this tool's own web app uses.
- Every test pair's bad version is now caught **40 of 40** on the command line (Claims Portal, PayDesk, ExpenseDesk,
  AgentDesk, LoanDesk); every good version still has nothing at medium or above; this tool's own review is clean.
  One fix to a test app: AgentDesk's good refund approval now refuses a staff member's own refund.
  Benchmark 103 of 103, 0 false alarms.

## 0.9.17 (2026-12-03)
- **Fix:** Trivy rates some advisories (common for Go modules) with severity "UNKNOWN". The tool did not recognise
  it, so the whole dependency and container check failed and every Go review was Incomplete. An unrated
  vulnerability cannot be shown to be minor, so it now counts as HIGH. Found by the LoanDesk web-app run.

## 0.9.16 (2026-12-03)
- **Go support.** 25 Go rules (net/http, database/sql, golang-jwt), each with a planted flaw and a safe look-alike:
  SQL built from request data or `fmt.Sprintf`, `sh -c` commands, path traversal (including upload file names),
  SSRF, `InsecureSkipVerify`, `sslmode=disable`, MD5/SHA passwords, `math/rand` tokens, cookies without HttpOnly or
  Secure, JWTs without expiry or a fixed signing method, signing secrets in code, personal information in logs,
  error text returned to callers, a login check whose error is ignored (`user, _ := currentUser(r)`), privileged
  fields decoded from the request body, `template.HTML`, open redirects, `net/http/pprof` on the public server, CORS
  for every origin, servers without timeouts, uploads with no size limit, world-readable or in a public folder.
  Account-enumeration messages and database passwords in connection addresses now cover Go too.
- **Go routes:** `mux.HandleFunc("GET /path", a.requireLogin(a.handler))` is linked to its login and role
  middleware, or to a login check in the handler whose error is acted on. Go web apps now get the internet-facing
  requirements (rate limiting with `x/time/rate`, security headers).
- A container whose running image is a full build image (golang, rust, maven, gradle, a JDK or .NET SDK) is reported.
- **Accepted false alarms:** an entry in `.code-reviewer-baseline.json` with `"kind": "false-alarm"` records a finding
  a person checked and found is not real. Unlike a known issue it can cover a BLOCKER, it must give the reason, and
  every one is listed in both the summary and the technical report. This tool's own review uses it for four made-up
  keys in old versions of its tests (git history); its review now has nothing at medium or above.
- Test pair 5 (LoanDesk, Go): bad **2 of 40 -> 37 of 40** on the command line (the web app adds the vulnerable Go
  modules through Trivy); good 0 findings, no longer Incomplete. Benchmark **101 of 101**, 0 false alarms.

## 0.9.15 (2026-12-02)
- **Staff-only routes in the profile** (`staff_only_routes`, also on the web app's project page): routes only staff
  or admins may use. Each must check the role, or it is critical. Route names alone cannot show this (an "import"
  is staff-only in one app and a customer's own upload in another), so the owner says which routes need it.
  Claims Portal #25 (the staff-only imports) is caught once they are listed.
- **Column names from the keys of an object passed in** (JavaScript/TypeScript) are critical: update helpers are
  usually given a request body. Keys filtered through a fixed allow-list (`ALLOWED.includes`) are recognised as safe
  by both this rule and the general dynamic-names rule. PayDesk #10 is now critical.
- Where two rules report the same flaw on the same code, the stricter finding is kept.
- The secret scanners skip the same folders as the rest of the review (`node_modules`, `.venv`, `__pycache__` ...)
  in current files; git history is still scanned in full. Fake test values in this tool's own tests are now built
  from pieces, so current files no longer look like committed keys.
- Test pair 5 (LoanDesk, Go) recorded: Incomplete, 2 of 40, because there are no Go rules yet (the language gap).
- Benchmark 76 of 76, 0 false alarms.

## 0.9.14 (2026-12-02)
- **AI agents (1.E.1, started).** A new check reads every tool an AI agent declares (Anthropic `input_schema`,
  OpenAI functions, `@tool`) and what the tool's code does with the model's arguments. Reported: a tool that runs
  them as SQL, code or a command, fetches any URL or opens any file path (critical: anyone whose text reaches the
  model can steer it); a tool that moves money or deletes data with no person approving; a tool that sends to any
  address the model gives (the usual way data is stolen through an agent); tool results passed back with nothing
  saying they are data, not instructions (indirect prompt injection).
- New AI rules, each with a planted flaw and a safe look-alike (benchmark 75 of 75, 0 false alarms): tools chosen
  with `getattr` on the model's tool name; prompts telling the model to follow instructions in emails or pages;
  system prompts built from function arguments; whole personal records (`customer`, `employee`) sent to the AI
  provider, Python and JavaScript/TypeScript (1.E.2, started); agent loops with no step limit; replies used without
  checking for a refusal.
- Also: CORS open to every origin (FastAPI, Flask), passwords compared as plain text, personal information in
  `log.info(f"...")` lines, webhooks that do not check the sender's signature, role checks in FastAPI dependencies
  (`Depends(require_staff)` with `user.get("role") not in ...`).
- Where data goes: AI tracing services (LangSmith, switched on through `LANGCHAIN_TRACING_V2`) are listed and
  checked against the approved services; email services are named (Postmark, SendGrid, Mailgun, Resend), so an
  approved Postmark is no longer reported as an unapproved "Email service".
- **Test pair 4: AgentDesk (AI support agent with tools), 40 planted flaws, written before the tool was run on it.**
  Bad: 18 of 40 caught on 0.9.13, **38 of 40** now (the 2 left are business logic). Good: 0 findings after one fix
  to the test app itself (it had an outdated PyJWT with known holes; the tool was right) and one tool fix (the role
  dependency). PayDesk #29 (employee record sent to the AI) newly caught: 37 of 40.

## 0.9.13 (2026-12-01)
- **Security fix (ED-D13): found secrets are no longer sent out to be "verified".** By default detect-secrets checks
  some secrets by sending them to their service (for example posting to a Slack webhook) and silently drops any the
  service rejects. In the Docker web app, which has internet access, the ExpenseDesk Slack webhook was posted to
  Slack and then left out of the report. The tool now runs it with `--no-verify`: nothing found in reviewed code
  leaves the machine, and a credential that fails a check today is still reported as committed. A test guards it.
  Command-line runs without internet access were not affected, which is why they caught it.
- ExpenseDesk recorded from the web app (0.9.12): bad 35 of 40 caught fully (#11 only partly, fixed here), good
  Ready to release.

## 0.9.12 (2026-12-01)
- **Django (1.D.3 finished for Django):** the route check reads `urls.py` and links every route to its view:
  `LoginRequiredMiddleware` with `@login_not_required` exceptions, `@login_required`, `@permission_required`,
  `@user_passes_test`, `@staff_member_required`, the login and permission mixins, and REST framework routers.
  Approval routes (`approve`, `grant`) now need a role check like admin routes. A route with no login check in an
  internet-facing project that holds personal information is critical.
- **Django security settings:** `ALLOWED_HOSTS = ["*"]`, a weak first password hasher (MD5, SHA1), session or CSRF
  cookies without Secure, CORS open to every origin, REST framework open by default (`AllowAny`, critical; no default
  set, high), uploads stored under the public static folder.
- **New code rules (1.D.2 finished), each with a planted flaw and a safe look-alike (benchmark 66 of 66, 0 false
  alarms):** `fields = "__all__"` on forms and serializers (mass assignment); login messages that say an account
  does not exist, in any code shape; the `random` module used for tokens; `@csrf_exempt`; XML external entities;
  server-side template injection; `|safe`, autoescape off and `mark_safe` (XSS); upload fields without type
  validators; uploads read into memory with no size limit.
- A container that starts a development server (`runserver`, `flask run`, `--reload`, `next dev`, `nodemon`) is
  reported (high).
- Fixed false alarms and double counts found by test pair 3: an open redirect reported for a fixed same-site path
  and for a `next` value already checked with `url_has_allowed_host_and_scheme` (ED-F1); one path traversal counted
  twice through `FileResponse(open(...))` (ED-D12). Django's `request.body` is recognised by the unsafe YAML rule.
- **Test pair 3: ExpenseDesk (Django and REST framework), 40 planted flaws, written before the tool was run on it.**
  Bad: 17 of 40 caught on 0.9.11, **36 of 40** now (the 4 left are business logic). Good: 2 false alarms on 0.9.11,
  0 now. Claims Portal #20 (upload size limit) is newly caught. PayDesk and this tool's own review: still clean.

## 0.9.11 (2026-12-01)
- **Login and role checks on every route (1.D.3, first part).** A new check lists every route the project exposes,
  for Next.js (route handlers, `middleware.ts` / `proxy.ts` matchers and their public paths), FastAPI (route and
  router dependencies, HTTP login middleware), Flask (login decorators, `before_request`) and Express, and how each
  is protected: login middleware, a check in the handler, public by its name (login, password reset, health), or
  no login check found. The table is in every technical report and in review.json. Findings: a route with no login
  check (critical on admin-type routes and on routes the profile lists as sensitive); an admin route that checks the
  login but not the role (role helpers such as `requireStaff` are recognised from their definition in any file);
  a Next.js middleware that leaves `/api` out, so each API route has to protect itself.
- **Mass assignment (JS/TS):** the whole request body passed into an update or create is reported, unless it went
  through a schema check first (zod `parse` / `safeParse`, `pick`). Benchmark: 56 of 56, 0 false alarms.
- The progress log says why a check did not run ("bandit: NOT RUN (not applicable to this project)").
- Found by running the new check on this tool's own web app: a FastAPI `@app.middleware("http")` that sends anyone
  not logged in to the login page now counts as protecting every route except the paths it leaves open.
- PayDesk bad: 36 of 40 caught (was 33): #4, #19, #25. Good versions and this tool's own review: still clean.

## 0.9.10 (2026-12-01)
- **PD-F2** Licences: only strong copyleft (GPL, AGPL, SSPL, EUPL) is HIGH ("may oblige TForge to publish its own
  code"). Weak copyleft (LGPL, MPL, EPL, CDDL) is LOW, explaining that its duties cover the library, not TForge code
  that uses it unmodified as a separate library. SPDX expressions are read properly: with "OR" the less restrictive
  choice counts, with "AND" the more restrictive, and GPL with a linking exception (Classpath) is weak. Every
  Next.js 15/16 app was failing on the LGPL image library `sharp`.
- **PD-F3** Logging the AI reply's model and usage (`reply.model`, `reply.usage`) is recognised as AI call logging.
- Test pairs 1 and 2 recorded from the web app (0.9.9, all scanners): Claims Portal bad 35 of 40 caught fully, good
  0 findings; PayDesk bad 33 of 40, good 14 licence false alarms (fixed here).

## 0.9.9 (2026-12-01)
- **New checks (1.D.2), Python and JavaScript/TypeScript, each with a planted flaw and a safe look-alike in the
  benchmark (now 55 of 55 caught, 0 false alarms):** SSRF (the server fetching a URL from the request, unless the
  host is checked against an allow-list first); path traversal, including upload file names used as paths; open
  redirects; node-serialize `unserialize`; prototype pollution (`_.merge` of request data); JWTs that accept
  `alg: none`, are read with `decode` (no signature check) or never expire; session cookies without HttpOnly or
  Secure; passwords hashed with MD5/SHA; login messages that reveal whether an account exists (JS); SQL built with
  `${...}` in template strings and SQL column names built at run time (JS); database passwords in connection
  addresses in code; Next.js production source maps; secrets exposed to browsers through `NEXT_PUBLIC_`, `VITE_` or
  `REACT_APP_`.
- Test pair 2 (PayDesk, TypeScript/Next.js) defects fixed:
  - **PD-F1** A placeholder password in a connection address in `.env.example` (`change-me`) was a critical
    "committed secret". Placeholder passwords in connection addresses are now set aside and listed, like other
    obvious placeholders.
  - **PD-D1** Next.js, Hono, Fastify and Django projects are recognised as web apps, so internet-facing projects are
    checked for security headers and rate limiting (only Express, Flask and FastAPI were before).
  - **PD-D2** SQL built with `${...}` in a helper function is caught, not only when request data is visible.
  - **PD-D3** Request data read with `await req.json()` (Next.js) and written into the AI system prompt is caught.
  - **PD-D4** Personal fields inside a logged object (`console.info('x', { email })`) are caught.
  - **PD-D5** A telemetry SDK, and tokens kept in `localStorage`, are reported once per file, not once per line.
  - **PD-D6** `unserialize` on request data is reported itself, not only through the vulnerable library.
- Tokens read from `localStorage` (not only written there) are reported.
- Test pair 1 and 2 re-measured on the command line (Trivy and gitleaks not installed): PayDesk bad 33 of 40 caught
  fully (was 14), Claims Portal four more caught (#15, #16, #19, #21); both good versions 0 findings.

## 0.9.8 (2026-12-01)
- **D11** The summary said "Passed: nothing found" for pip-audit and npm audit when their findings had been merged
  into Trivy's report of the same library (0.9.7). A merged finding now counts for every tool that found it, and the
  line says the issues are listed with Trivy's report.
- Test pair 1, round 2 confirmed in the web app: bad version 31 of 40 caught fully (was 28), 0 rated too low, 9
  missed (all planned); good version 0 findings.

## 0.9.7 (2026-12-01)
- **F1** False alarm on AI token-count variables (`input_tokens`, `output_tokens`, `max_tokens`) in TF-PII-IN-LOGS
  and TF-PII-IN-LOGS-JS: excluded via negative-lookahead metavariable-regex. Benchmark: 0 false alarms.
- **D1** Deduplication used 10-line blocks; two findings for the same rule in the same file were merged if their
  code happened to fall in the same block. Replaced with line-range overlap detection: findings are only merged when
  their matched code actually overlaps.
- **D2** pickle/yaml.load(unsafe)/shell=True with request data were rated MEDIUM/HIGH by Bandit because it cannot
  see data flow. Added three TForge Semgrep rules (TF-PICKLE-FROM-REQUEST, TF-YAML-UNSAFE-FROM-REQUEST,
  TF-SHELL-FROM-REQUEST) that detect these patterns directly and rate them BLOCKER. Bandit B301/B302/B506 and
  B602(HIGH-confidence) are also escalated to BLOCKER: TForge never uses these calls safely.
- **D3** TF-LOGIN-USER-ENUMERATION fired once per branch in a login block (up to 3 findings for 1 flaw).
  Restructured to anchor on the first `if $U is None` branch only; fires exactly once per block.
- **D4** Personal information accessed via `body.get('phone')` and similar `dict.get()` calls inside log/print
  statements was not caught. New rule TF-PII-GET-IN-LOGS detects these patterns.
- Benchmark updated: 32 of 32 planted flaws caught (was 28), 0 false alarms.
- **D5** npm is installed in the Docker image, so npm audit runs in the web app and the Docker command.
- **D6** A check that applies to the project but whose tool is missing (npm audit with a package-lock.json and no
  npm) makes the review Incomplete instead of showing a quiet NOT RUN.
- Test pair 1, round 2 (web app in Docker, all scanners): good version Ready to release with 0 findings; bad version
  28 of 40 caught fully. It found four more defects, fixed here:
  - **D7** A Bandit finding was dropped whenever any TForge finding was within 3 lines, so a different flaw on a
    nearby line disappeared (the predictable `/tmp` file next to the shell command). Bandit findings are now dropped
    only when the nearby TForge rule reports the same flaw.
  - **D8** With gitleaks installed, detect-secrets did not run, and secrets only detect-secrets recognises (a JWT
    signing secret) were missed. Both now run and their findings are combined; the same secret is reported once.
  - **D9** One unprotected route was reported twice (the profile's sensitive-route rule and the general rule).
  - **D10** pip-audit, npm audit and Trivy reporting the same vulnerable library gave two findings. Now one, at the
    stricter severity, naming every tool that reported it.
  - Starting a review without choosing a zip shows the message on the project page, not a bare error page.
- Version number is 0.9.7 everywhere (it still said 0.9.6).

## 0.9.6 (2026-11-30)
- Every review now runs twice on the same code, independently, and the two results are compared (1.V.6). Identical:
  "Consistency check: both runs identical (N findings)" on the progress log and both reports. Any difference (a
  finding seen in only one run, or a check that ran differently): the result is Incomplete, every finding from both
  runs is kept and marked "found in only one of the two runs", and the reports say what differed. Reviews take about
  twice as long. Only the test suite may switch it off, and the reports then say so.
- Test pair 1 (Claims Portal: bad with 40 planted flaws, good with all fixed) and its answer key, with the baseline
  (1.V.1). Verification workstream 1.V added to the roadmap and plan, ahead of further features.
- Test runner no longer collects the test applications' own tests (tests/fixtures).

## 0.9.5 (2026-11-27)
- Detailed plans for every open step in docs/plan/ (Stage 1, Stage 2, Stages 3-5): what exactly is built, how
  (design, tools, data), how it is tested, when it is done, dependencies, risks and estimates. New steps 1.B.15
  (feedback loop into the benchmark) and 2.0 (local model evaluation). A test fails if an open roadmap step has no
  detailed plan section. Roadmap principle 8 and the agreed Stage 1 order of work.
- docs/roadmap.md is now the structured plan for Stages 1 to 5: every step numbered (e.g. 1.C.4), with its status
  (done with version / to do / in progress / blocked with what it waits for) and when it counts as done. Every pull
  request ticks its steps. A test fails if step IDs repeat, a done step has no version, or a blocked step does not
  say what it waits for.
- Project profile: "allow the AI review" now says it is locked until Stage 2 (1.A.8).

## 0.9.4 (2026-11-27)
- docs/roadmap.md: the principles every change follows (no assumptions, no single check trusted alone, nothing left
  out, accuracy measured, strict by default, TForge IP never leaves unprotected, people decide until the tool has
  earned trust) and the stages set by the product owner (1: automated review without AI; 2: AI with IP masking;
  3-4: the tool does the final review; 5: AI fixes), with proposed criteria for moving between stages.
- The AI review is locked in Stage 1: even when a profile allows it, nothing is sent to an AI model until Stage 2's
  masking of TForge code is built and proven. A dry run (sends nothing) remains for testing the masking.

## 0.9.3 (2026-11-27)
- Never "safe" on an assumption: SQL whose column or table names are built at run time (values parameterised) is HIGH,
  not MED. The review cannot prove no caller passes a name from a request, so the code is "Not ready yet" until the
  names are checked against an allow-list, or the owner records it as a known issue with a due date.
- Strict is the default gate for every project (fail at MED), following TForge's "strictest gate" rule. "Standard"
  (fail at HIGH) only applies when the project owner deliberately chooses it, and the report says so. A project with
  no profile is strict too.

## 0.9.2 (2026-11-27): Phase 2 started
- Organisational duties (an Information Officer, contracts, policies, training ...) are Notifications: never passed
  or failed, because they are not about the code. Reports say so wherever they appear.
- New "Policies and documents applied" register on every report: every document the reviewer has been given, the
  fingerprint of the file used, and exactly how it is applied, including what is not applied yet. A document added
  to policies/ without an entry fails the build; at run time it shows as NOT MAPPED, never silently ignored.
- ISO mapping re-verified against the supplied official texts: ISO 27001 (all 93 Annex A controls and clauses 4-10),
  ISO 42001 (all 65 items), ISO 9001 (all 38). The re-supplied POPIA, EU AI Act, NIST and guide files are identical
  to the copies in policies/.

## 0.9.1 (2026-11-27)
- More accurate SQL findings, from a real review: when every value is passed as a parameter and only column or table
  names are built into the SQL (`SET {cols} WHERE id=?`), it is now TF-SQL-DYNAMIC-NAMES (MED: check the names against
  an allow-list), not a BLOCKER. Values built into the text (`= '{name}'`, `%`, `+`, `.format`) stay BLOCKER.
- Reports no longer hide public web addresses: `TOKEN_URL = "https://identity.xero.com/connect/token"` was shown as
  [REDACTED:SECRET]. Addresses with a user:password@ or a ?query are still redacted.
- Benchmark: 28 of 28 planted flaws caught, 0 false alarms.

## 0.9.0 (2026-11-27): improvement plan, Phase 1 (part 1)
- The same code gives the same counts: when the deeper analysis stops at its time limit in a large file (this
  depends on how busy the machine is), it is listed in a new Coverage section instead of counted as a medium issue.
- New Coverage section in the technical report (and in the summary's "could not do"): each language, how many files,
  which checks analysed it, languages with no code-pattern rules yet, analysis limits and what was left out.
- Both reports name the code reviewed (zip, repository and branch, or folder).
- Wrong-project warning: code that doesn't look like what the project reviewed before (e.g. ATLAS uploaded into Code
  Reviewer) waits for confirmation before it is reviewed under that project's name.
- Run a review again without uploading again: the code is kept encrypted for one hour (key in memory only), then
  deleted automatically; "Delete it now" deletes it sooner.
- Private repositories from "Review the code": a token field for one review (kept in memory only, for the same hour;
  only on localhost or HTTPS), a "?" button explaining how to create a read-only GitHub or Bitbucket token, and
  encrypted saved tokens for administrators (key outside the data folder).
- Command version: Ctrl+C prints "Review stopped." instead of an error.
- Accuracy benchmark: every TForge rule has a planted flaw (tests/fixtures/vulnerable_app) and a safe look-alike
  (tests/fixtures/safe_app). Measured: 27 of 27 caught, 0 false alarms. The result ships with the tool, is shown in
  every report, and a test fails if it is out of date or any rule misses or raises a false alarm.

## 0.8.5 (2026-11-26)
- Fixed wording: "What they are" said "AI providers or models the profile has not approved" and "outside services
  the profile has not approved" for every AI or data-sharing finding, even when the approved lists were empty and
  nothing had been checked against them. Only real approval findings use those words now. Others read "data sent
  to outside services" (e.g. several AI providers), "AI use the profile does not declare" or "AI use to record or
  check". The summary's AI threat line no longer says "not approved" either.

## 0.8.4 (2026-11-26)
- The command shows its progress as it goes (each check as it finishes, with the time taken), and every two minutes
  names any check still running. Before, it printed nothing until the end, so a long review looked frozen. The web
  app's progress log gets the same "still running" lines.
- The command can review a zip directly (`code-reviewer project.zip`), unpacked safely exactly as the web app does
  (links skipped, unsafe paths and zip bombs refused). On Windows this avoids Docker's slow shared folders: a large
  project shared as a folder could take hours, while its zip is reviewed at the same speed as in the web app.

## 0.8.3 (2026-11-26)
- Fixed: zips made on Windows (Compress-Archive stores folders with backslashes) were unpacked as single oddly named
  files, so skip lists and test-code rules did not match. A clean project could look full of critical issues.
- pip-audit now also reads pyproject.toml and lock files (uv.lock, poetry.lock, pdm.lock), not only requirements*.txt.
  Locked versions are checked exactly; version ranges are reported as not pinned. Files are only read, never installed.
  Its upgrade advice stays on the installed line (mcp 1.29.0 -> 1.30.0, not 2.2.0, which would break Semgrep).
- The project now has a uv.lock. CI, the Docker image and the installers install exactly those versions (with file
  hashes), and CI fails if the lock is out of date.
- Semgrep 1.187 pins versions of mcp, opentelemetry and wcmatch with published vulnerabilities; fixed versions are
  forced instead (tool.uv override-dependencies). All tests pass and a before/after review of a real project gives
  identical findings. The self-review is now clean: no critical, high or medium issues.

## 0.8.2 (2026-11-26)
- The result is graded instead of PASS/FAIL: Ready to release, Not ready yet (high issues to fix or record with an
  owner and due date), Blocked (critical issues must be fixed) or Incomplete (a check could not run). What stops a
  release is unchanged. The review page, lists, both reports and the command use the same words, older reviews
  included, and the review page shows what the issues are ("18 outdated libraries; 10 AI providers or models the
  profile has not approved; ...").
- Injection findings are described accurately ("could make the app run their own code, queries or commands").

## 0.8.1 (2026-11-26)
- Deleting is a plain option everywhere: a Delete link beside each project and each review, and a button on the
  project and review pages. Each opens a short confirmation page with Cancel (a project also asks for its name).
- A placeholder such as YOUR_TOKEN set instead of a real repository token is ignored, and the pages say so.
- GDPR and PCI DSS rows appear in the compliance table only when the profile switches them on.

## 0.8.0 (2026-11-26)
- The project profile now changes the review, and each report says how ("How this project's profile shaped the
  review"). Internet-facing projects: reachable weaknesses raised to HIGH, security headers and rate limiting
  required. Special, children's or financial data: privacy findings raised. Card payments: card numbers are
  BLOCKERs (new Luhn-checked card number check, published test cards ignored) with PCI DSS. EU users: GDPR Art 32
  and 44. AI marked unused but found in the code: HIGH. Owner's description and notes go into the reports and the
  AI review's context.
- New profile settings: strictness (fail at MED), test code (relaxed or strict), folders to leave out.
- "What it does" is no longer lost when the profile is read back.
- Web and installed app: delete a project (type its name to confirm) or a single review; admins only on the web app.
  The profile is a section that opens on demand, with a line under each setting saying what it changes.
- Private repositories by link, with a read-only token kept outside the app's pages (OS key store or server
  environment), passed to git in its environment and removed from error messages. Clearer messages when a
  repository can't be fetched.
- All times in South African time (SAST), including older records; `CODE_REVIEWER_TZ` changes it.
- Recent reviews show project names; a project's "last change" updates when a review finishes.
- The base64 rule no longer flags building an HTTP Basic login header (`user:token`).

## 0.7.1 (2026-11-26)
Fixes from the first ATLAS review (a large TypeScript monorepo): fewer false alarms and no duplicate entries.
- One finding per package version for known vulnerabilities, listing every CVE and the one version that fixes them
  all (a lock file can hold the same package several times).
- One finding per unapproved AI model, listing where it appears. Only real model names count: product, package and
  route names such as `claude-code`, `deepseek-harness-sdk` or `deepseek-official` are not models.
- Approved providers, models and services are never assumed: new projects start with them empty, and an empty list
  turns that check off (the profile says so) instead of flagging everything.
- A workspace lock file at the top of a monorepo covers every package under it.
- Recorded test snapshots and fixtures are not "data dumps" unless they hold real-looking personal details.
- Findings in test code are noted at LOW and never fail a review on their own (secrets excepted); Python asserts in
  tests are not reported.
- The shell rule only flags `child_process` calls, not a database's `db.exec(sql)`; the raw-HTML rule ignores fixed
  text such as `innerHTML = ''`.
- File-name-to-hash manifests (`api-gateway.md: <hash>`) are set aside as not secrets, and listed.
- Redaction no longer hides hyphenated names (dates, file names, package names) in reports.
- DeepSeek, Perplexity, Exa, E2B and telemetry hosts are recognised in "Where data goes"; placeholder hosts
  (.invalid, .test, .example) are ignored.
- The summary groups repeats of the same check into one line with a count. Large files are one entry.
- npm audit explains when a project uses pnpm or yarn (Trivy checks those lock files instead).

## 0.7.0 (2026-11-26)
- Three ways to run one engine: the command, an installed app (Windows, macOS, Linux) and a web app.
  `engine.run_review()` is shared, so all three give the same result (checked: identical findings from the
  packaged app and the command).
- App: projects, a profile form (no YAML needed), zip / folder / repository-link intake, progress, both reports,
  review history, AI settings. Installed app: 127.0.0.1 only, launch token, Host check, key in the OS key store.
  Web app: argon2 passwords, signed HttpOnly SameSite cookies, CSRF tokens, login limits, one login error
  message, audit log, security headers, upload limits. Uploaded code is only read, never run, and deleted after.
- Zip intake rejects path traversal, absolute paths, links and zip bombs; repository links must be https on an
  allowed host (no internal addresses, no credentials in links).
- Packaging: PyInstaller recipe; GitHub workflow builds and smoke-tests Windows (.exe installer), macOS (.dmg,
  Apple Silicon) and Linux (.tar.gz) packages with the latest gitleaks and Trivy bundled.
- Packaging bugs found by running the package: Python 3.14 helper processes, Semgrep's pysemgrep re-exec, and a
  mypyc module (tomli) missing from the bundle. All fixed.

## 0.6.0 (2026-11-26)
- ISO/IEC 42001:2023, ISO/IEC 27001:2022 and ISO 9001:2015 applied in full: all 221 clauses and Annex A
  controls listed with their treatment (automated, evidence, people); every report shows coverage per
  standard and the technical report lists every item. ISO 42001 now cited with official A.x numbering.
- New checks from the standards: data dumps committed to the repository (27001 A.8.12), real-looking personal
  data in test or seed data (A.8.33); good-practice checks for environment separation (A.8.31), security
  event logging (A.8.15), change records (A.8.32, 9001 8.5.6) and documentation (9001 7.5).
- Fixed: results were not consistent. Semgrep's data-flow analysis has an internal time limit and, on AEGIS's
  1,700-line server.js, sometimes dropped a raw-SQL BLOCKER without any error (one run in three). Added a
  pattern-only twin rule that always fires, and incomplete analysis is now reported as ANALYSIS-INCOMPLETE.

## 0.5.0 (2026-11-25)
- One command: `code-reviewer` in a project does everything (profile, checks, AI review, reports).
- Two outputs: `review-summary` (plain English: result, must-fix, threats, what was checked, what works well,
  improvements even if passed, what people must check, compliance, limits) and `review-technical` (code with
  the line marked, fix, worked fix example in the project's language, AI fix code).
- Project profile `.code-reviewer.yml`, created by questions on first run: approved AI providers, models and
  services become HIGH findings when broken; sensitive routes must have login checks; regulations follow
  the data and regions.
- Project stages: `new` (fails from MED, nothing parked) and `existing` (fails from HIGH, known-issues draft).
  BLOCKERs can never be parked.
- Strengths and improvements: protective practices found, and ones worth adding even when the review passes.
- Fixes found on the way: reports never repeat the secrets they found (Bandit put one in a title); report
  folders are never re-scanned; test files in subfolders count as tests (AEGIS was wrongly reported as having
  none); test files don't count as places data is sent; prose under a "secrets" key is not a secret.

## 0.4.0 (2026-11-24)
- Phase 3: optional AI review (`--ai`, `--ai-dry-run`). Claude checks findings in context, explains them,
  suggests fixes and looks for missed issues in risky files. Redaction before sending; secret files never
  sent; AI verdicts and suggestions are advisory and never change PASS/FAIL; outages show NOT RUN.
- `scripts/eval_ai.py` measures the AI against planted flaws, decoy alarms and a manipulation attempt.
- A leak test caught unquoted `SECRET=value` lines and `.env` files reaching the payload; both fixed.

## 0.3.0 (2026-11-24)
- Phase 2: AI rules (prompt injection, model output executed or rendered as HTML), privacy rules (personal data
  and credentials in logs, telemetry SDKs), data-flow inventory of every outside service, AI broker and
  multiple-provider findings, checksum-checked SA ID number detection.
- Report: "Where data goes", compliance summary mapped to POPIA / EU AI Act / ISO 42001 clauses (titles checked
  against the source texts), and the organisational checklist.
- New TF-JS-ROUTE-NO-AUTH: sensitive Express routes with no login middleware. Found on the AEGIS test run.
- JS SQL rule now catches raw request SQL passed straight to query().
- AI-provider line rule replaced by the inventory (cut AEGIS noise from 18 findings to 2).

## 0.2.0 (2026-11-24)
- First real-project test (AEGIS) drove these fixes:
  - 9 JavaScript/TypeScript rules; report names languages that have no rules yet
  - JS SQL rule now tracks request data to the query (taint), so safe allow-listed queries are not flagged
  - Obvious secret false alarms (placeholder values, detection regexes) are set aside and listed, never hidden
  - Semgrep evidence read from the file (Semgrep OSS now hides it)
  - Missing JS lock file is a finding; Bandit "audit" hints are LOW; duplicate Bandit/Semgrep findings merged

## 0.1.0 (2026-11-24)
- Phase 1: `code-reviewer scan`, scanners for secrets, Semgrep (9 TForge rules), Bandit, pip-audit,
  npm audit, Trivy and project hygiene; Markdown/HTML/JSON/SARIF reports; gate; baseline and exclusions.
