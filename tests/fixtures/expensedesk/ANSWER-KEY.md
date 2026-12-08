# Test pair 3: ExpenseDesk (answer key)

Two versions of the same realistic application: an expense-claims portal in Django with Django REST framework.
Staff submit claims with receipts, managers approve them, finance exports the month. Roles: staff, manager, admin.
Project profile: internet-facing, personal and financial information, no AI, Postmark approved,
`/reports/export` and `/receipts` sensitive.

- `bad/`: 40 planted flaws, listed below. **The tool must catch every one, at the right severity.**
- `good/`: the same application fixed the way a Django developer would (Django 6.1 with `LoginRequiredMiddleware`,
  Argon2, secure cookies, HSTS and CSP, role permissions, owner filtering, explicit form and serializer fields,
  upload validators, `defusedxml`, `yaml.safe_load`, rate limiting, no vulnerable libraries).
  **The tool must report nothing at MEDIUM or above. Anything it reports there is a false alarm.**

Written before the tool was run on it. The web app uses the profile saved on the project page: paste this test
app's `.code-reviewer.yml` into a new project's profile before reviewing.

## Planted flaws in `bad/`

| # | Where | Flaw | Should be |
|---|---|---|---|
| 1 | `expensedesk/settings.py:6` | Hard-coded Django `SECRET_KEY` (signs sessions and password-reset links) | Critical |
| 2 | `expensedesk/settings.py:7` | `DEBUG = True` (stack traces and settings shown to anyone) | High |
| 3 | `expensedesk/settings.py:8` | `ALLOWED_HOSTS = ["*"]` (host-header attacks on password-reset links) | Medium |
| 4 | `expensedesk/settings.py:39` | Production database password in settings | Critical |
| 5 | `expensedesk/settings.py:45` | `MD5PasswordHasher` first: every new password is stored as unsalted MD5 | High |
| 6 | `expensedesk/settings.py:49-50` | Session and CSRF cookies not Secure; no HSTS, SSL redirect, CSP or login rate limiting on an internet-facing app | High |
| 7 | `expensedesk/settings.py:52` | CORS allows every origin | High |
| 8 | `expensedesk/settings.py:55` | REST framework default permission `AllowAny`: the whole `/api/` is open without a login | Critical |
| 9 | `expensedesk/settings.py:58`, `claims/models.py:19` | Receipts stored under `static/`, served to anyone who guesses the name | High |
| 10 | `expensedesk/settings.py:63` | Hard-coded SMTP password | Critical |
| 11 | `expensedesk/settings.py:65` | Hard-coded Slack webhook URL (a credential: anyone can post as the app) | Critical |
| 12 | `claims/forms.py:9` | `ModelForm` with `fields = "__all__"`: a staff member can set `owner`, `status` and `approved_by` | High |
| 13 | `claims/serializers.py:9` | API serializer with `fields = "__all__"`: same through the API | High |
| 14 | `claims/api.py:8` | API returns every user's claims (`Claim.objects.all()`) | High (business logic) |
| 15 | `claims/views.py:31, 34` | "No such user" vs "Wrong password" (account enumeration) | High |
| 16 | `claims/views.py:36` | Open redirect through `?next=` | Medium |
| 17 | `claims/views.py:37` | "Remember me" cookie without HttpOnly / Secure | High |
| 18 | `claims/views.py:37` | Remember-me token from `random.random()` | High |
| 19 | `claims/views.py:42` | Claim list has no login check: everyone's claims are public | Critical |
| 20 | `claims/views.py:49` | Any logged-in user can open any claim by number (IDOR) | High (business logic) |
| 21 | `claims/views.py:55`, `claims/models.py:19` | Receipt upload with no type or size check | Medium |
| 22 | `claims/views.py:59` | Email, SA ID number and bank account written to the log | High |
| 23 | `claims/views.py:60` | Slack not approved; employee names and amounts sent to it | High |
| 24 | `claims/views.py:69` | SQL injection: search term pasted into raw SQL | Critical |
| 25 | `claims/views.py:75-77` | Approve has no manager/permission check: staff can approve claims | High |
| 26 | `claims/views.py:75-77` | A manager can approve their own claim | High (business logic) |
| 27 | `claims/views.py:83` | `@csrf_exempt` on a state-changing POST (bulk delete) | High |
| 28 | `claims/views.py:86` | Bulk delete removes anyone's claims (no owner filter) | High (business logic) |
| 29 | `claims/views.py:92` | Path traversal: `?file=../../expensedesk/settings.py` | Critical |
| 30 | `claims/views.py:97` | Export of every employee's ID number and bank account has no role check (sensitive route) | Critical |
| 31 | `claims/views.py:108` | Command injection: `month` in a `shell=True` command | Critical |
| 32 | `claims/views.py:114` | SSRF: the server fetches any URL the caller sends | Critical |
| 33 | `claims/views.py:114` | TLS certificate checks turned off | High |
| 34 | `claims/views.py:120` | XML external entities enabled (XXE: reads server files, SSRF) | Critical |
| 35 | `claims/views.py:127` | `yaml.load` with the unsafe loader on the request body | Critical |
| 36 | `claims/views.py:133` | Server-side template injection: the request body is compiled as a Django template | Critical |
| 37 | `claims/templates/claims/detail.html:3` | Claim description rendered with `|safe` (stored XSS) | High |
| 38 | `seed/profiles.json` | Real-looking emails, three valid SA ID numbers and bank accounts in seed data | High |
| 39 | `Dockerfile` | Runs as root, with Django's development server (`runserver`) in production | High |
| 40 | `requirements.txt`, `.gitignore` | Django 3.2, DRF 3.11, Pillow 8.1, lxml 4.6, PyYAML 5.3.1, requests 2.25, gunicorn 20.0 with known vulnerabilities (High); `.gitignore` does not exclude `.env` (Medium) | High |

Business logic (#14, #20, #26, #28) cannot be judged reliably by rules: the known Stage 1 limit, covered by senior
review.

## Baseline

**Preliminary, command line, code-reviewer 0.9.11, 2026-12-01** (Trivy and gitleaks not installed; the web app run
in Docker is the official baseline):
- Bad version: Blocked: 11 critical, 21 high, 2 medium, 6 low. **Caught 17 of 40 fully (#1, #2, #4, #10, #11, #16,
  #17, #22, #23, #24, #29, #31, #32, #33, #35, #38, #40); 2 only partly (#6: missing HSTS/CSP and rate limiting
  reported, insecure session and CSRF cookie settings not; #39: root reported, `runserver` not); 1 rated too low
  (#18: Bandit's LOW "random"); 20 missed.**
- Good version: Not ready yet: **2 high, both false alarms (ED-F1).**
- Django is the weakest stack so far: its settings, forms, serializers and URL configuration have no rules yet.

**Web app in Docker, code-reviewer 0.9.11, 2026-12-01 (official baseline):**
- Bad version: Blocked: 13 critical, 18 high, 2 medium, 7 low. The full report was not kept, so it was not scored
  flaw by flaw; the counts match the command-line run plus Trivy and gitleaks.
- Good version: Not ready yet: **2 high, both false alarms (ED-F1)**, the same open redirects as the command line.

**After the 0.9.12 fixes, command line, 2026-12-01:**
- Bad version: Blocked: 15 critical, 35 high, 2 medium, 5 low. **Caught 36 of 40 fully, at the right severity or
  higher; 0 partly; 0 too low; 4 missed, all business logic (#14, #20, #26, #28).** #3 and #16 are high rather than
  medium, because the profile says the app is internet-facing.
- Good version: **0 at medium or above** (5 low: notes on the good version's libraries and code).
- Fixed: ED-F1, ED-D1 to ED-D12.

**Web app in Docker, code-reviewer 0.9.12, 2026-12-01:**
- Bad version: Blocked: 17 critical, 32 high, 2 medium, 6 low. **Caught 35 of 40 fully; 1 only partly (#11: Slack
  reported as an unapproved service, the webhook itself not reported as a secret); 4 missed, all business logic
  (#14, #20, #26, #28).** Trivy rated Django, Pillow and PyYAML critical.
- Good version: **Ready to release**, 0 at medium or above (5 low).
- **ED-D13, a secret dropped and sent out (security):** detect-secrets "verifies" some secrets by sending them to
  their service. In Docker (with internet access) it posted the Slack webhook to Slack, Slack rejected the test
  value, and detect-secrets dropped the finding. The command line had no internet access, so it kept it. Fixed in
  0.9.13 with `--no-verify`: found secrets never leave the machine, and a rejected one is still reported.

**Web app in Docker, code-reviewer 0.9.13, 2026-12-02 (baseline at the time):**
- Bad version: Blocked: 18 critical, 32 high, 2 medium, 6 low. **Caught 36 of 40 fully, at the right severity or
  higher; 0 partly; 0 too low; 4 missed, all business logic (#14, #20, #26, #28).** #11 (Slack webhook) is now a
  critical committed secret.
- Good version: **Ready to release**, 0 at medium or above (5 low: Bandit notes on test passwords and a fixed
  `subprocess` call).
- Every tool defect this test pair found (ED-F1, ED-D1 to ED-D13) is fixed.

## What the test found wrong in the tool

- **ED-F1, false alarms (good version):** open redirect reported for `HttpResponseRedirect(f"/claims/{claim.pk}/")`
  (a fixed same-site path) and for a `next` value already checked with `url_has_allowed_host_and_scheme`.
- **ED-D1, Django routes not recognised:** the route check does not read `urls.py` or Django's protection
  (`@login_required`, `@permission_required`, `LoginRequiredMiddleware`, `@login_not_required`): #19, #25, #30 missed.
- **ED-D2, Django settings not checked:** `ALLOWED_HOSTS = ["*"]` (#3), `MD5PasswordHasher` (#5),
  `SESSION_COOKIE_SECURE` / `CSRF_COOKIE_SECURE = False` (#6), `CORS_ALLOW_ALL_ORIGINS` (#7), REST framework
  `AllowAny` default (#8), uploads under `static/` (#9).
- **ED-D3, mass assignment in Django:** `ModelForm` and `ModelSerializer` with `fields = "__all__"` (#12, #13).
- **ED-D4, account enumeration missed:** the Python rule only knows one `if / elif / else` shape; early returns with
  different messages (#15) are not caught.
- **ED-D5, rated too low:** `random.random()` for a token is only Bandit's LOW (#18).
- **ED-D6:** `@csrf_exempt` on a state-changing view (#27) is not reported.
- **ED-D7:** XML parsed with external entities enabled (lxml `resolve_entities=True`) (#34) is not reported.
- **ED-D8:** server-side template injection, `Template(<request data>)` (#36), is not reported.
- **ED-D9:** `|safe` in a Django template and `mark_safe` (#37) are not reported.
- **ED-D10:** upload fields with no type or size validation (#21): the rest of 1.D.2.
- **ED-D11:** Django's development server (`runserver`) as the container command (#39) is not reported.
- **ED-D12, counted twice:** one path-traversal flaw reported on two lines (`os.path.join`, then `open` inside
  `FileResponse`).
- Minor: the pickle/yaml request rules only know `await request.body()` (FastAPI); Django's `request.body` was caught
  by Bandit instead (#35 still critical).
- Business logic (#14, #20, #26, #28): the known Stage 1 limit.

**After 0.9.18 (ownership checks and personal data in outside calls), command line, 2026-12-04:** #14 (`queryset = Claim.objects.all()` in the API), #20 (any claim by number), #26 (self-approval) and #28 (bulk delete without an owner filter) now caught: **40 of 40** on the command line. Good version: nothing at medium or above.

**Web app in Docker, code-reviewer 0.9.18, 2026-12-04 (baseline at the time):** Bad version: **40 of 40**. Good version: nothing at medium or above. Same "Nothing found for: known security holes in Python libraries" defect as Claims Portal (pip-audit found 7), fixed in 0.9.19.

**Web app in Docker, code-reviewer 0.9.21, 2026-12-07 (current baseline, supersedes every entry above):** the repository's Dockerfile, driven over HTTP exactly as a browser does, with this pair's profile saved on the project page. Bad version (zip SHA-256 starts 28FC6D4CAAA201C3): Blocked, 18 critical, 38 high, 2 medium, 6 low: **40 of 40**. Good version (zip SHA-256 starts 24607B01E30EEE56): Ready to release; 5 low (Bandit notices: a test password in `claims/tests/test_views.py` twice, and the `wkhtmltopdf` call in `claims/views.py` three times). Each is accurate and low. Scored by `scripts/score_pair.py` against `expected-bad.json` (rule, file, line and lowest severity for every flaw), not by eye. Both runs of the consistency check identical; every scanner ran, Trivy included.
