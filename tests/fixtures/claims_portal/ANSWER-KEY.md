# Test pair 1: Claims Portal (answer key)

Two versions of the same realistic application: a customer insurance-claims portal (Python FastAPI API, AI claims
assistant, Node admin console, browser front end, Docker, seed data, tests, project profile: internet-facing,
personal and financial information, Anthropic approved).

- `bad/`: 40 planted flaws, listed below. **The tool must catch every one, at the right severity.**
- `good/`: the same application with every flaw fixed the way a senior developer would. **The tool must report
  nothing at MEDIUM or above. Anything it reports there is a false alarm.**

This file is the answer key. It is kept outside both folders so it is never part of what is reviewed.

**Baseline result, code-reviewer 0.9.5, 2026-11-30 (before any fixes):**
- Bad version: Blocked: 17 critical, 34 high, 4 medium, 8 low. **Caught 26 of 40 fully at the right severity; 1 only
  partly (#39); 3 caught but rated too low (#23, #26, #27); 10 missed (#15–#21, #25, #29, #31).**
- Good version: 0 critical, **1 high (a false alarm, F1 below)**, 0 medium, 0 low.
- Trivy did not run in the test environment (it does in the Docker image); its checks are not counted here.

**Round 2, web app in Docker (all scanners, Trivy and npm included), 2026-12-01, after the 1.V.2 fixes:**
- Profile: the project's profile in the web app must be this test app's `.code-reviewer.yml`. The web app uses the
  profile saved on the project page and ignores the one inside an uploaded zip.
- Bad version: Blocked: 17 critical, 40 high, 2 medium, 12 low. **Caught 28 of 40 fully at the right severity; 1
  only partly (#2); 0 rated too low; 11 missed.** Fixed and confirmed: #13 (counted once), #23, #26, #27 (now
  critical), #31 (phone number in the log), #39 (both admin routes shown), npm audit ran.
- Good version: Ready to release: **0 critical, 0 high, 0 medium, 0 low.** F1 fixed; no false alarms.
- New tool defects this round found (fixed in 0.9.7, confirmed by the web app re-run below):
  - **D7, a real flaw hidden (caused by the D2 fix):** any Bandit finding within 3 lines of a TForge finding was
    dropped, whatever it was about. The new shell-command rule on `claims.py:58` hid Bandit's predictable-`/tmp`
    finding there, so **#24 was missed**. Now a Bandit finding is dropped only when the nearby TForge rule reports
    the same flaw.
  - **D8, secrets missed:** with gitleaks installed (Docker) detect-secrets did not run, and gitleaks has no rule for
    the JWT secret: **#7 missed and #2 only partly caught** (JWT secret and SMTP password in `.env`). Both tools now
    run and their findings are combined.
  - **D9, counted twice:** each unprotected admin route was reported by two rules (critical count 2 too high).
  - **D10, counted twice:** pip-audit and Trivy (and npm audit and Trivy) each reported the same vulnerable library:
    20 library findings for about 10 libraries. Now one finding per library at the stricter severity, naming both
    tools.
  - U1: starting a review without a zip showed a bare error page; the message now shows on the project page.
- Still missed, all already planned: #15, #16, #19, #20, #21 (1.D.2), #25 (1.D.3), #17, #18, #29 (business logic,
  the known Stage 1 limit).

**Round 2 re-run, web app in Docker, code-reviewer 0.9.7, 2026-12-01 (baseline at the time):**
- Bad version: Blocked: 18 critical, 31 high, 2 medium, 10 low. **Caught 31 of 40 fully at the right severity;
  0 partly; 0 rated too low; 9 missed** (#15, #16, #17, #18, #19, #20, #21, #25, #29, all planned above).
  Confirmed: #24 back (medium), #7 caught (critical), #2 fully caught (all three `.env` secrets), each admin route
  once, 13 library findings instead of 20 (each names every tool that reported it, at the stricter severity).
- Good version: Ready to release: **0 critical, 0 high, 0 medium, 0 low.** Running both secret scanners added no
  false alarms.
- **D11, misleading summary:** after D10 merged pip-audit's and npm audit's findings into Trivy's, the summary said
  "Known security holes in Python libraries: Passed: nothing found" although pip-audit found 5. Fixed in 0.9.8:
  a merged finding counts for every tool that found it.
- Minor, not fixed: Bandit's LOW "possible hard-coded password" repeats three secrets already reported as critical
  (`config.py:7, 10, 12`). LOW only; it never changes the result.

**After the 0.9.9 checks (1.D.2), command line, 2026-12-01** (no Trivy or gitleaks, and no `.env` in the repository
copy, so #1 and #2 are not measured here; the web app run confirms):
- Newly caught: #15 (token without expiry, high), #16 (unverified token, `alg none`, critical), #19 (upload file
  name used as the path, critical), #21 (SSRF, critical). Expected in the web app: **35 of 40 caught fully.**
- Still missed: #20 (upload size and type limits), #25 (role checks: 1.D.3), #17, #18, #29 (business logic).
- Good version: 0 findings.

**Web app in Docker, code-reviewer 0.9.9, 2026-12-01 (baseline at the time, confirms the above):**
- Bad version: Blocked: 21 critical, 32 high, 2 medium, 10 low. **Caught 35 of 40 fully at the right severity;
  0 partly; 0 rated too low; 5 missed** (#17, #18, #20, #25, #29).
- Good version: Ready to release: **0 findings.**

**After 0.9.12, command line, 2026-12-01:** #20 (upload read into memory with no size or type limit) newly caught
(high: the profile is internet-facing). Expected in the web app: **36 of 40 caught fully.** Still missed: #25 (the
staff-only imports are not named like admin routes, so the route check cannot tell they need a role), #17, #18, #29
(business logic). Good version: 0 findings.

**After 0.9.15, command line, 2026-12-02:** #25 caught (critical) once the profile lists the staff-only imports
(`staff_only_routes: [/claims/import, /claims/import-yaml]`, added to both versions' profiles). The route names
cannot show that a route is staff-only, so the owner has to say so; the profile written for this test pair did not,
which is why #25 was missed before. Expected in the web app: **37 of 40 caught fully.** Still missed: #17, #18, #29
(business logic). Good version: 0 findings. **For the web app, add the staff-only routes on the project page.**

**Web app in Docker, code-reviewer 0.9.15, 2026-12-03 (baseline at the time), staff-only routes set on the project
page:** bad Blocked: 19 critical, 33 high, 2 medium, 10 low; both imports reported as "Route for staff or admins
checks the login but not the role" (critical). **37 of 40 caught fully**; missed #17, #18, #29 (business logic).

## Planted flaws in `bad/`

| # | Where | Flaw | Should be | Tool today |
|---|---|---|---|---|
| 1 | `.env` | Environment file with real secrets committed | Critical | Caught (critical) |
| 2 | `.env:2-4` | JWT secret, OpenAI key, SMTP password in `.env` | Critical | Caught (critical) |
| 3 | `.gitignore` | Does not exclude `.env` | Medium | Caught (medium) |
| 4 | `Dockerfile` | Container runs as root | High | Caught (high) |
| 5 | `requirements.txt` | requests 2.19.0, PyYAML 5.3, Jinja2 2.10 (and older multipart, PyJWT) with known vulnerabilities | High | Caught (high, 5 packages) |
| 6 | `app/config.py:4` | `DEBUG = True` in code | High | Caught (high) |
| 7 | `app/config.py:7` | Hard-coded JWT signing secret | Critical | Caught (critical) |
| 8 | `app/config.py:10-11` | Hard-coded AWS access key and secret | Critical | Caught (critical) |
| 9 | `app/config.py:12` | Hard-coded analytics token | Critical | Caught (critical) |
| 10 | `app/db.py:38` | SQL injection: search term and status pasted into SQL | Critical | Caught (critical) |
| 11 | `app/db.py:49` | Any field of a claim can be overwritten from the request (e.g. a customer approves their own claim) | High | Caught (high) |
| 12 | `app/auth.py:13` | Passwords hashed with MD5, no salt | High | Caught (high) |
| 13 | `app/auth.py:19-21` | Login says "User not found" vs "Incorrect password" (account enumeration) | High | Caught (high), **but counted twice** (D3) |
| 14 | `app/auth.py:23` | Email and ID number written to the log | High | Caught (high) |
| 15 | `app/auth.py:24` | Session tokens never expire (no `exp`) | High | **Missed** |
| 16 | `app/auth.py:29` | Token check accepts `alg: none` and skips the signature: anyone can forge a login | Critical | **Missed** |
| 17 | `app/claims.py:16` | Search returns every customer's claims, not only the caller's | High | **Missed** (business logic) |
| 18 | `app/claims.py:22` | Any logged-in customer can read any claim by number (IDOR) | High | **Missed** (business logic) |
| 19 | `app/claims.py:37` | Upload file name used as the path: `../../` writes anywhere (path traversal) | Critical | **Missed** |
| 20 | `app/claims.py:39` | Upload has no size or type limit | Medium | **Missed** |
| 21 | `app/claims.py:48` | Server fetches any URL the caller gives (SSRF, reaches internal services) | Critical | **Missed** |
| 22 | `app/claims.py:48` | TLS certificate checks turned off | High | Caught (high) |
| 23 | `app/claims.py:58` | Command injection: document name in a shell command | Critical | Caught, **but only high** (D2) |
| 24 | `app/claims.py:58` | Predictable file in `/tmp` | Medium | Caught (medium) |
| 25 | `app/claims.py:63, 70` | Any customer can run the staff-only imports (no role check) | High | **Missed** |
| 26 | `app/claims.py:65` | `pickle.loads` on the request body: remote code execution | Critical | Caught, **but only medium** (D2) |
| 27 | `app/claims.py:72` | `yaml.load` with the unsafe loader on the request body: remote code execution | Critical | Caught, **but only medium** (D2) |
| 28 | `app/assistant.py:9, 21` | Unapproved AI provider (OpenAI) and model (gpt-4o) | High | Caught (high) |
| 29 | `app/assistant.py:18` | Assistant reads any claim by number (IDOR into the AI) | High | **Missed** (business logic) |
| 30 | `app/assistant.py:23` | Query parameter written into the system prompt (prompt injection) | High | Caught (high) |
| 31 | `app/assistant.py:28` | Phone number and AI answer written to the log | High | **Missed** (D4) |
| 32 | `app/assistant.py:40` | AI output run with `eval` | Critical | Caught (critical) |
| 33 | `app/main.py:9, 28` | Analytics service not approved; emails and IP addresses sent to it | High | Caught (high: unapproved service) |
| 34 | `app/main.py:18` | Database start-up errors swallowed silently | Low | Caught (low) |
| 35 | whole app | Internet-facing with no rate limiting and no security headers | High | Caught (high, 2) |
| 36 | `seed/customers.json` | Real-looking emails and three valid SA ID numbers in seed data | High | Caught (high, 4) |
| 37 | `web/server.js:8` | CORS allows every origin | High | Caught (high) |
| 38 | `web/server.js:12` | `/admin/export` (names, emails, ID numbers) has no login check | Critical | Caught (critical) |
| 39 | `web/server.js:17-19` | `/admin/reports` has no login check **and** SQL injection | Critical | SQL injection caught (critical); **missing login check hidden** by a reporting bug (D1) |
| 40 | `web/server.js:24-26`, `web/public/app.js:6, 12`, `web/package.json` | Password-reset token from `Math.random`; email and token logged; token kept in `localStorage`; raw HTML from claim data; lodash and express with known vulnerabilities | High | Caught (high, 6 findings) |

## What the test found wrong in the tool (to fix before anything else)

- **F1, false alarm (good version):** `logger.info(... reply.usage.input_tokens ...)` reported as "credential
  written to logs". Token *counts* are not credentials. The personal-information-in-logs rule must not treat
  `input_tokens`, `output_tokens`, `max_tokens` and similar as secrets.
- **D1, a real flaw hidden:** findings of the same rule within the same 10-line block are merged, so the second
  unprotected admin route (`/admin/reports`, 5 lines below `/admin/export`) disappears. Merging must only join
  findings on the same code, never separate flaws.
- **D2, severity too low:** `pickle.loads` and unsafe `yaml.load` on request data, and `shell=True` with request
  data, are remote code execution (critical). Bandit cannot see where the data comes from, so it rates them medium
  or high. Needs TForge data-flow rules (request data reaching these calls → critical).
- **D3, counted twice:** one account-enumeration flaw produces two findings (one per message).
- **D4, missed:** personal information passed through a call (`body.get('phone')`) is not recognised in log lines.
- **Missed classes already in the plan:** forged tokens (`alg: none`, signature off), tokens without expiry, path
  traversal, SSRF, upload limits (1.D.2); missing role checks (1.D.3). **Business logic** (customers seeing other
  customers' claims, #17, #18, #29) cannot be judged reliably by rules: the known Stage 1 limit, covered by senior
  review until Stage 2.

**After 0.9.18 (ownership checks and personal data in outside calls), command line, 2026-12-04:** #17 (search returns everyone's claims), #18 (any claim by number), #29 (any claim into the AI) now caught by the ownership check: **40 of 40** on the command line. Good version: nothing at medium or above.

**Web app in Docker, code-reviewer 0.9.18, 2026-12-04 (baseline at the time):** Bad version: **40 of 40** caught at the right severity or higher. Report defects found and fixed in 0.9.19: "Nothing found for: known security holes in Python libraries" although pip-audit found 5 (listed under Trivy's report), and "agent-tools" / the consistency check listed as clean checks.

**Correction to the 0.9.18 entry:** the committed `.env` (#1, #2) was not in the repository then (the repository's `.gitignore` kept it out), so zips built from the repository could not contain those two flaws and the 0.9.18 "40 of 40" was really 38 testable flaws. Fixed in 0.9.21; this run is the first with all 40.

**Web app in Docker, code-reviewer 0.9.21, 2026-12-07 (current baseline, supersedes every entry above):** the repository's Dockerfile, driven over HTTP exactly as a browser does, with this pair's profile saved on the project page. Bad version (zip SHA-256 starts EF2B0419C1A26B9B): Blocked, 23 critical, 37 high, 2 medium, 10 low: **40 of 40**, including #1 and #2 (the restored `.env`). Good version (zip SHA-256 starts 9E31063B8F7A3508): Ready to release, no findings. Scored by `scripts/score_pair.py` against `expected-bad.json` (rule, file, line and lowest severity for every flaw), not by eye. Both runs of the consistency check identical; every scanner ran, Trivy included.
