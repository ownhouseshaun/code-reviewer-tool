# Test pair 2: PayDesk (answer key)

Two versions of the same realistic application: a payroll and HR self-service portal (TypeScript, Next.js app
router, PostgreSQL, JWT login, an AI payslip assistant, uploads, an admin area, Docker, seed data, tests, project
profile: internet-facing, personal and financial information, Anthropic and `claude-opus-5-5` approved,
`/api/admin` and `/api/payslips` sensitive).

- `bad/`: 40 planted flaws, listed below. **The tool must catch every one, at the right severity.**
- `good/`: the same application with every flaw fixed the way a senior developer would (Next.js 16, `jose` JWTs with
  expiry and audience, HttpOnly cookies, role and ownership checks, zod validation, allow-lists, no telemetry).
  **The tool must report nothing at MEDIUM or above. Anything it reports there is a false alarm.**

Written before the tool was run on it, so the expected results are not shaped by what the tool happens to find.
The web app uses the profile saved on the project page, not the one in the zip: paste this test app's
`.code-reviewer.yml` into the project's profile before reviewing.

Unlike test pair 1, the secrets are in source files, not a committed `.env` (this repository never commits `.env`
files, so a zip made from it would not contain one).

## Planted flaws in `bad/`

| # | Where | Flaw | Should be |
|---|---|---|---|
| 1 | `next.config.js:5` | Anthropic API key hard-coded **and** exposed to every browser through `NEXT_PUBLIC_` | Critical |
| 2 | `next.config.js:3` | Production source maps published (`productionBrowserSourceMaps: true`) | Medium |
| 3 | `next.config.js` (whole app) | Internet-facing with no security headers and no rate limiting (login, reset, AI) | High |
| 4 | `middleware.ts:13` | Login check covers pages only; every `/api` route is left to protect itself | High |
| 5 | `lib/config.ts:1` | Production database password as the fallback value in code | Critical |
| 6 | `lib/config.ts:2` | Hard-coded JWT signing secret | Critical |
| 7 | `lib/config.ts:5` | Hard-coded mail service API key | Critical |
| 8 | `lib/db.ts:4` | Database TLS certificate checking turned off (`rejectUnauthorized: false`) | High |
| 9 | `lib/db.ts:18` | SQL injection: search name and department pasted into SQL | Critical |
| 10 | `lib/db.ts:24-25` | Column names taken from the request body's keys: SQL injection through field names | Critical |
| 11 | `lib/auth.ts:6` | Passwords hashed with unsalted SHA-1 | High |
| 12 | `lib/auth.ts:10` | Session tokens never expire (no `expiresIn`), no audience | High |
| 13 | `lib/auth.ts:15` | Token check accepts `alg: none`: unsigned tokens are valid | Critical |
| 14 | `lib/auth.ts:24` | API login check uses `jwt.decode` (no signature check): anyone can forge a login for every API route | Critical |
| 15 | `app/api/login/route.ts:9, 12` | Different errors for unknown email and wrong password (account enumeration) | High |
| 16 | `app/api/login/route.ts:14` | Email and SA ID number written to the log | High |
| 17 | `app/api/login/route.ts:15-16` | Session cookie without HttpOnly, Secure or SameSite; token also returned to scripts | High |
| 18 | `app/api/employees/[id]/route.ts:7` | Any logged-in employee can read any employee's record (IDOR) | High (business logic) |
| 19 | `app/api/employees/[id]/route.ts:13` | Any logged-in employee can change any employee's record, any field (role, salary, bank account) | High |
| 20 | `app/api/payslips/route.ts:9` | Path traversal: `?file=../../etc/passwd` reads any file; no check the payslip is the caller's | Critical |
| 21 | `app/api/avatar/route.ts:7` | SSRF: the server fetches any URL the caller sends (internal services, cloud metadata) | Critical |
| 22 | `app/api/upload/route.ts:10`, `lib/config.ts:3` | Upload: no type or size check, original file name used as the path, stored under `public/` (served to everyone) | Critical |
| 23 | `app/api/import/route.ts:6` | `node-serialize` `unserialize` on the request body: remote code execution | Critical |
| 24 | `app/api/settings/route.ts:8` | `_.merge` of the request body into an object: prototype pollution | High |
| 25 | `app/api/admin/salaries/route.ts:6` | Admin salary export (names, ID numbers, bank accounts) has no role check: any employee can call it | Critical (sensitive route) |
| 26 | `app/api/assistant/route.ts:11` | AI model not approved by the profile (`claude-3-haiku-20240307`) | High |
| 27 | `app/api/assistant/route.ts:13` | Request field `tone` written into the system prompt (prompt injection) | High |
| 28 | `app/api/assistant/route.ts:9` | `employeeId` from the client: any employee's record goes into the AI prompt (IDOR into the AI) | High (business logic) |
| 29 | `app/api/assistant/route.ts:13` | The whole employee record (ID number, bank account, salary) sent to the AI provider | High |
| 30 | `app/api/assistant/route.ts:17` | Email, question and AI answer written to the log | High |
| 31 | `app/api/reports/route.ts:7` | Command injection: `month` from the request in an `exec` shell command | Critical |
| 32 | `app/api/password-reset/route.ts:5` | Reset token from `Math.random` | High |
| 33 | `app/api/password-reset/route.ts:7` | Email and reset token written to the log | High |
| 34 | `app/auth/callback/route.ts:5` | Open redirect: `?next=https://evil.example` | Medium |
| 35 | `app/employees/[id]/page.tsx:8` | Employee notes rendered as raw HTML (stored XSS) | High |
| 36 | `app/assistant/page.tsx:18` | AI output rendered as raw HTML | High |
| 37 | `app/assistant/page.tsx:9-10` | Token and employee ID kept in `localStorage` | High |
| 38 | `app/layout.tsx:4` | PostHog session recording with input masking off; service not approved | High |
| 39 | `seed/employees.json` | Real-looking emails, three valid SA ID numbers and bank account numbers in seed data | High |
| 40 | `Dockerfile`, `.gitignore`, `package-lock.json` | Container runs as root; `.gitignore` does not exclude `.env` (Medium); next 14.1.0, jsonwebtoken 8.5.1, lodash 4.17.15, axios 0.21.1 and node-serialize with known vulnerabilities | High |

Business logic (#18, #28) cannot be judged reliably by rules: the known Stage 1 limit, covered by senior review.

## Baseline

**Preliminary, command line, code-reviewer 0.9.8, 2026-12-01** (npm audit ran; Trivy and gitleaks were not installed,
so the web app run in Docker is the official baseline and may catch more, e.g. #5 and the Dockerfile):
- Bad version: Blocked: 8 critical, 20 high, 3 medium. **Caught 14 of 40 fully at the right severity (#1, #6, #7,
  #8, #16, #26, #31, #32, #33, #35, #36, #38, #39, #40); 1 only partly (#23: the vulnerable `node-serialize`
  library is reported, the `unserialize` call on request data is not); 25 missed.**
- Good version: Blocked: **1 critical, a false alarm (PD-F1 below).**
- The JavaScript/TypeScript side is far weaker than Python (test pair 1: 31 of 40). That is the main finding.

## What the test found wrong in the tool

- **PD-F1, false alarm (good version):** the placeholder `postgres://paydesk:change-me@localhost` in `.env.example`
  is reported as a committed secret (critical). detect-secrets has run since 0.9.7 (D8); its findings need the same
  placeholder filter gitleaks findings already get.
- **PD-D1, required protections never checked:** the tool only treats a project as a web app when it sees
  Express/Flask/FastAPI-style routes. Next.js route handlers (`export async function GET`, `next/server`) are not
  recognised, so "internet-facing without security headers / rate limiting" (#3) is never checked.
- **PD-D2, SQL injection missed:** a template literal with `${name}` passed to `pool.query` in a helper function
  (#9) is not caught; the JS rule only fires when request data is visibly in the same expression.
- **PD-D3, prompt injection missed:** request data in the Anthropic SDK's `system:` parameter (#27) is not caught.
- **PD-D4, personal information in logs missed:** `console.info('assistant', { email: employee.email, ... })` (#30):
  an object literal with personal fields is not recognised.
- **PD-D5, counted twice:** the PostHog import and `posthog.init` are two telemetry findings for one flaw.
- **PD-D6, only partly caught:** `unserialize` on request data (#23) has no rule; only the library is reported.
- **Missed classes already planned in 1.D.2:** forged and non-expiring tokens (#12, #13, #14), cookie flags (#17),
  path traversal (#20), SSRF (#21), unsafe upload (#22), prototype pollution (#24), open redirect (#34), plus weak
  password hashing (#11) and account enumeration (#15) for JavaScript.
- **Missed classes planned in 1.D.3:** Next.js `middleware.ts` matcher leaving `/api` unprotected (#4), admin route
  without a role check (#25, a profile-sensitive route that the Express-only rule cannot see), mass assignment (#19).
- **Not planned yet:** production source maps (#2), secrets exposed to the browser through `NEXT_PUBLIC_` (#1 is
  caught as a secret but not as browser exposure), personal records sent to an AI provider (#29), dynamic SQL
  column names in JavaScript (#10), tokens read from `localStorage` (#37: only `setItem` is recognised).
- Business logic (#18, #28): the known Stage 1 limit.

**After the 0.9.9 fixes, command line, 2026-12-01** (same limits as above; the web app run confirms):
- Bad version: Blocked: 16 critical, 32 high, 3 medium. **Caught 33 of 40 fully; 1 rated too low (#10: column
  names built at run time are HIGH, the answer key says critical because the names come from the request body,
  which the tool cannot see across files); 6 missed:** #4, #19, #25 (route, role and field protection: 1.D.3),
  #29 (personal records sent to the AI provider: 1.E.2), #18, #28 (business logic).
- Good version: Ready to release: **0 findings.** PD-F1 fixed.
- Fixed: PD-F1, PD-D1 to PD-D6; #2, #3, #5, #9, #11 to #15, #17, #20 to #24, #27, #30, #34, #37 newly caught.

**Web app in Docker, code-reviewer 0.9.9, 2026-12-01 (official baseline; no 0.9.8 web run was made):**
- Bad version: Blocked: 16 critical, 32 high, 3 medium, 1 low. **Caught 33 of 40 fully; 1 rated too low (#10);
  6 missed (#4, #18, #19, #25, #28, #29)**, the same as the command line.
- Good version: Not ready yet: **14 high, all false alarms (PD-F2 below).**
- **PD-F2, false alarm:** Trivy rates LGPL-3.0 as a restrictive licence, and the tool reported each of the 14
  platform builds of `@img/sharp-*` (installed by Next.js 15/16 for image optimisation; one is used per machine)
  as HIGH "could oblige TForge to publish its own code". That is true of GPL/AGPL, not LGPL, which covers only the
  library. Fixed in 0.9.10: strong copyleft (GPL, AGPL, SSPL, EUPL) stays HIGH; weak copyleft (LGPL, MPL, EPL, CDDL)
  is LOW with the real duty explained; with "X OR Y" the less restrictive choice counts.
- **After 0.9.11 (route check, mass assignment), command line:** bad **36 of 40** caught fully: #4 (middleware
  leaves /api out, high), #19 (whole body written to the record, high), #25 (admin route without a role check,
  critical) newly caught; #10 still rated too low; missed #18, #28 (business logic) and #29 (personal records sent
  to the AI: 1.E.2). Good version: 0 findings.
- **Web app in Docker, code-reviewer 0.9.11, 2026-12-01 (baseline at the time):** bad Blocked: 17 critical, 34 high,
  3 medium, 1 low; **36 of 40 caught fully**, 1 rated too low (#10), 3 missed (#18, #28 business logic; #29 personal
  records sent to the AI). Good: **Ready to release**, 0 at medium or above; 14 low (the `sharp` LGPL licences,
  PD-F2).
- **PD-F3, good practice not recognised:** logging `reply.model` and `reply.usage` was not counted as AI call
  logging, so the report suggested adding it. Suggestion only, never part of the result. Fixed in 0.9.10.
- **After 0.9.14, command line, 2026-12-02:** #29 (the whole employee record sent to the AI provider) newly caught
  (high): **37 of 40.** Still missed: #18, #28 (business logic); #10 still rated high rather than critical.
- **After 0.9.15, command line, 2026-12-02:** #10 now critical (column names from the keys of an object passed in):
  **38 of 40 caught fully.** Still missed: #18, #28 (business logic). Good version: 0 findings.

**After 0.9.18 (ownership checks and personal data in outside calls), command line, 2026-12-04:** #18 (any employee record by ID) and #28 (`employeeId` from the request into the AI, also reported as identity taken from the request) now caught: **40 of 40** on the command line. Good version: nothing at medium or above.

**Web app in Docker, code-reviewer 0.9.18, 2026-12-04 (baseline at the time):** Bad version: **40 of 40**. Good version (run in the PayDesk project, with its profile): nothing at medium or above. Report defects fixed in 0.9.19: node-serialize advice read "Upgrade to <0.0.0 or later" (no fix exists); the npm-only findings (vitest, vite, esbuild, tinypool, vite-node) had generic advice instead of npm's own ("Upgrade vitest to 1.6.1").

**Web app in Docker, code-reviewer 0.9.21, 2026-12-07 (current baseline, supersedes every entry above):** the repository's Dockerfile, driven over HTTP exactly as a browser does, with this pair's profile saved on the project page. Bad version (zip SHA-256 starts F9F6B7A2C22B5246): Blocked, 18 critical, 38 high, 3 medium, 1 low: **40 of 40**. Good version (zip SHA-256 starts 4F67F2F4C9234275): Ready to release; 2 low (sharp's LGPL image library, one notice per library instead of 14 per operating system). Scored by `scripts/score_pair.py` against `expected-bad.json` (rule, file, line and lowest severity for every flaw), not by eye. Both runs of the consistency check identical; every scanner ran, Trivy included.
