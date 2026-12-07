# Test pair 5: LoanDesk (answer key)

Two versions of the same realistic application: a small-loans API in **Go** (standard library `net/http`,
`database/sql` with PostgreSQL, JWT sessions). Customers log in, apply for loans and upload payslips; staff approve
loans; finance exports the loan book. Project profile: internet-facing (customers and staff), personal and
financial information, no AI, Postmark approved, `/admin` and `/reports/export` sensitive.

**Purpose: to show the tool's language gap honestly.** Test pairs 1 to 4 are Python and JavaScript/TypeScript, where
TForge has its own rules. Go has none yet, so this pair measures what the review catches in a language it has no
code-pattern rules for (only the language-neutral checks: secrets, dependencies, containers, data files, outside
services), and what has to be added.

- `bad/`: 40 planted flaws, listed below. **The tool must catch every one, at the right severity.**
- `good/`: the same API built carefully (`requireLogin` / `requireStaff` middleware, bcrypt, signed expiring
  cookies with algorithm and audience checks, `crypto/rand`, owner filtering, an allow-list for sort columns,
  typed profile updates, upload size, type and generated names, `html/template` escaping, a same-site redirect
  check, server timeouts, rate limiting, security headers, distroless non-root container, current modules). It
  builds, passes `go vet` and its own test. **The tool must report nothing at MEDIUM or above. Anything it reports
  there is a false alarm.**

Written before the tool was run on it. The web app uses the profile saved on the project page: paste this test
app's `.code-reviewer.yml` into a new project's profile before reviewing.

## Planted flaws in `bad/`

| # | Where | Flaw | Should be |
|---|---|---|---|
| 1 | `config.go:6` | Production database password in the connection address | Critical |
| 2 | `config.go:6` | Database connection with `sslmode=disable` (no TLS) | High |
| 3 | `config.go:7` | Hard-coded JWT signing secret | Critical |
| 4 | `config.go:8` | SMS API key as the fallback value in code | Critical |
| 5 | `config.go:9` | Uploads stored under the public `web/static` folder | High |
| 6 | `auth.go:16` | Passwords hashed with unsalted MD5 | High |
| 7 | `auth.go:27, 31` | "No account with that email" vs "Wrong password" (account enumeration) | High |
| 8 | `auth.go:34` | Session token never expires (no `exp`), no audience | High |
| 9 | `auth.go:36` | Email and session token written to the log | High |
| 10 | `auth.go:37` | Session cookie without HttpOnly, Secure or SameSite | High |
| 11 | `auth.go:38` | CSRF token from `math/rand` | High |
| 12 | `auth.go:47` | `jwt.Parse` key function accepts any signing method; no audience check (and `dgrijalva/jwt-go`, CVE-2020-26160) | High |
| 13 | `auth.go:56` | Password-reset code: six digits from `math/rand`, no expiry | High |
| 14 | `auth.go:58` | Email and reset code written to the log | High |
| 15 | `loans.go:11` | `/loans` returns every customer's loans with no login check | Critical |
| 16 | `loans.go:14, 42` | Database errors and the SQL text returned to the caller | Medium |
| 17 | `loans.go:28` | `/loans/get` ignores the login error (`user, _ :=`): no login is enforced | Critical |
| 18 | `loans.go:30` | Any loan can be read by number (IDOR) | High (business logic) |
| 19 | `loans.go:39` | SQL injection: search text pasted into the query with `fmt.Sprintf` | Critical |
| 20 | `loans.go:39` | SQL injection: `ORDER BY` column taken from the request | Critical |
| 21 | `loans.go:49-52` | `/profile` has no login check and writes `role`, `bank_account` and `id` from the request body (mass assignment, privilege escalation) | Critical |
| 22 | `loans.go:54` | Email, SA ID number and bank account written to the log | High |
| 23 | `loans.go:66`, `files.go:47` | SMS provider (Twilio) not approved; phone and SA ID number sent to it | High |
| 24 | `files.go:19` | Upload read into memory with no size limit | Medium |
| 25 | `files.go:20` | Upload saved under its original file name (path traversal: `../../config.go`) | Critical |
| 26 | `files.go:20` | No file type check; saved world-readable (0644) | High |
| 27 | `files.go:25` | Path traversal on download: `?file=../../config.go` | Critical |
| 28 | `files.go:30` | Command injection: `month` in an `sh -c` command | Critical |
| 29 | `files.go:34` | TLS certificate checks turned off (`InsecureSkipVerify: true`) | High |
| 30 | `files.go:37` | SSRF: the server fetches any URL the caller sends | Critical |
| 31 | `admin.go:11` | `/admin/loans/approve` checks the login but not the role; a customer can approve their own loan | Critical (sensitive route) |
| 32 | `admin.go:21` | `/reports/export` (names, ID numbers, bank accounts) checks the login but not the role | Critical (sensitive route) |
| 33 | `admin.go:38` | User text passed through `template.HTML` (escaping switched off: XSS) | High |
| 34 | `admin.go:42` | Open redirect through `?next=` | Medium |
| 35 | `main.go:6` | `net/http/pprof` imported on the public mux: memory, goroutines and profiles readable by anyone | High |
| 36 | `main.go:11-12` | CORS allows every origin, with credentials | High |
| 37 | `main.go:36` | `http.ListenAndServe` with no timeouts (slow-client attacks); no rate limiting or security headers on an internet-facing app | High |
| 38 | `seed/customers.json` | Real-looking emails, three valid SA ID numbers and bank accounts in seed data | High |
| 39 | `Dockerfile` | Runs as root, from the full `golang:1.16` image (compiler and tools in production) | High |
| 40 | `go.mod`, `.gitignore` | `dgrijalva/jwt-go` 3.2.0 (unmaintained, CVE-2020-26160), `golang.org/x/net` 2020, `gopkg.in/yaml.v2` 2.2.2 with known vulnerabilities (High); `.gitignore` does not exclude `.env` (Medium). `lib/pq` 1.2.0 is old but has no published advisory (checked in the GitHub and Go vulnerability databases, 2026-12-07), so it is not expected to be reported | High |

Business logic (#18) cannot be judged reliably by rules: the known Stage 1 limit, covered by senior review.

## Baseline

**Command line, code-reviewer 0.9.14, 2026-12-02 (gitleaks installed; no Trivy, so the Go modules and the
Dockerfile image were not checked; the web app run in Docker adds them):**
- Both versions: **Incomplete.** The code-pattern scanner (Semgrep) found no file it has rules for, and the tool
  treats "scanned 0 files although the project has code" as a failed check, not a pass. So the good version is not
  called safe, and the bad version cannot be either: the fail-safe works as intended.
- Bad version: 1 critical, 7 high, 1 medium. **Caught 2 of 40 fully (#4 SMS key, #38 seed data); 3 only partly
  (#23: Twilio reported as unapproved, the ID number sent to it not; #39: root reported, the full build image not;
  #40: `.gitignore` reported, the vulnerable modules need Trivy); 35 missed.** Also reported: no automated tests
  (true, not planted).
- Good version: 0 findings, but Incomplete for the reason above.

## What the test found wrong in the tool

- **LD-D1, no Go code-pattern rules:** none of the code flaws (#5-#22, #24-#37) can be seen. Every rule TForge has is
  Python, JavaScript/TypeScript or template text.
- **LD-D2, no Go routes:** the route check does not read `http.HandleFunc` / `mux.HandleFunc` or Go middleware, so
  missing login and role checks (#15, #17, #21, #31, #32) are invisible.
- **LD-D3, secrets in Go code:** the database password in a Go connection string (#1) and the JWT secret in
  `[]byte("...")` (#3) were not found by either secret scanner; the TForge database-address rule is Python and
  JavaScript only.
- **LD-D4, data sent to an outside service:** the SA ID number in the Twilio message (#23) is not traced.
- Good behaviour confirmed: a project in a language without rules is reported as **Incomplete**, never as Ready.

**After the 0.9.16 Go support, command line, 2026-12-03 (gitleaks installed; no Trivy):**
- Bad version: Blocked: 21 critical, 36 high, 1 medium. **Caught 37 of 40 fully, at the right severity or higher;
  2 only partly (#23: Twilio reported as unapproved, the ID number in the message not traced, the 1.E.2 data-flow
  gap; #40: `.gitignore` reported, the vulnerable Go modules need Trivy, which the web app runs); 1 missed (#18,
  business logic).** #19 and #20 share one finding on the same `fmt.Sprintf` line.
- Good version: **0 findings** and no longer Incomplete (one change to the test app: `/continue` now sits behind
  `requireLogin`, because a route with no login check whose name does not say it is public is reported).
- Fixed: LD-D1 (25 Go rules), LD-D2 (Go routes and middleware), LD-D3 (Go database password and JWT secret).
  LD-D4 (data sent inside an outside call) remains part of 1.E.2.

**Web app in Docker, code-reviewer 0.9.16 / 0.9.17, 2026-12-03:**
- 0.9.16: both versions Incomplete. **LD-F1, tool defect:** Trivy rates some Go advisories "UNKNOWN", which the tool
  did not accept, so the whole dependency and container check failed. Fixed in 0.9.17 (an unrated vulnerability
  counts as HIGH).
- 0.9.17 (baseline at the time), profile set on the project page: bad **Blocked: 21 critical, 42 high, 1 medium, 1 low.
  Caught 38 of 40 fully** (Trivy now reports `dgrijalva/jwt-go`, `x/crypto`, `x/net`, `x/sys`, `x/text`,
  `yaml.v2`, so #40 is complete); 1 partly (#23, the ID number inside the SMS); 1 missed (#18, business logic).
- Good: Not ready yet, **1 high, correct:** the `golang.org/x/crypto v0.45.0` pinned in the test app has 17 published
  vulnerabilities. The test app was wrong, not the tool; it now uses current modules (x/crypto 0.59.0, x/time
  0.16.0, golang-jwt 5.4.0, lib/pq 1.12.3, Go 1.26) and still builds and passes its tests.

**After 0.9.18 (ownership checks and personal data in outside calls), command line, 2026-12-04:** #18 (any loan by number) and #23 (the SA ID number placed in the SMS) now caught: **40 of 40** on the command line. Good version: nothing at medium or above.

**Web app in Docker, code-reviewer 0.9.18, 2026-12-04 (baseline at the time):** Bad version: Blocked, 21 critical, 48 high, 1 medium, 1 low: **40 of 40**, including #18 and #23. Trivy has no published advisory for `lib/pq` 1.2.0, so that part of #40 is not expected; the other modules in #40 are reported. Good version: 1 high (`golang.org/x/crypto v0.45.0`): the uploaded copy was the older good version, the current one pins 0.59.0 and has no finding on the command line (0.9.19). Report defects fixed in 0.9.19: Go module versions shown as `[REDACTED:CARD]`; `dgrijalva/jwt-go` advice said "a fixed version" when none exists; a Go development snapshot named as the fix with no explanation.

**Web app in Docker, code-reviewer 0.9.21, 2026-12-07 (current baseline, supersedes every entry above):** the repository's Dockerfile, driven over HTTP exactly as a browser does, with this pair's profile saved on the project page. Bad version (zip SHA-256 starts 11406FE9A6CA5E96): Blocked, 21 critical, 48 high, 1 medium, 1 low: **40 of 40**. Good version (zip SHA-256 starts A1C9A1E67DCD7803): Ready to release; 1 low (no HEALTHCHECK in the Dockerfile). One true suggestion: no environment setting (ISO 27001 A.8.31). Scored by `scripts/score_pair.py` against `expected-bad.json` (rule, file, line and lowest severity for every flaw), not by eye. Both runs of the consistency check identical; every scanner ran, Trivy included.
