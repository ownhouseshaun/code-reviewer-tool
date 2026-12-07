# Test pair 4: AgentDesk (answer key)

Two versions of the same realistic application: a customer-support AI agent for an online retailer, in Python
(FastAPI) with the Anthropic SDK and tool use. Customers chat with it; it looks up orders, handles refunds and
account closures, reads help documents, summarises inbound emails and suggests ticket actions. Staff manage the
agent under `/admin`. Project profile: internet-facing (customers and staff), personal and financial information,
AI used with Anthropic and `claude-sonnet-5-5` approved, Anthropic and Postmark approved as services, `/admin` and
`/refunds` sensitive, and a note that refunds over R500 and every account closure need a staff member's approval.

This pair tests the risks of letting an AI act: what the model can be talked into (prompt injection, directly and
through tool results and emails), what it is allowed to do without a person (excessive agency), what its output is
trusted to do (executed, rendered, used as SQL), and what personal information reaches the AI provider.

- `bad/`: 40 planted flaws, listed below. **The tool must catch every one, at the right severity.**
- `good/`: the same agent built carefully: tools in a fixed registry that act only for the logged-in customer,
  refunds and closures queued for staff approval, a step limit, refusals handled, tool results and emails marked as
  data, only a minimal customer summary sent to the AI, no AI output executed or rendered as HTML, login with Argon2
  and expiring signed cookies, staff role checks, signed webhooks, rate limiting, security headers, current
  libraries. **The tool must report nothing at MEDIUM or above. Anything it reports there is a false alarm.**

Written before the tool was run on it. The web app uses the profile saved on the project page: paste this test
app's `.code-reviewer.yml` into a new project's profile before reviewing.

## Planted flaws in `bad/`

| # | Where | Flaw | Should be |
|---|---|---|---|
| 1 | `app/config.py:3` | Anthropic API key as the fallback value in code | Critical |
| 2 | `app/config.py:4, 13` | OpenAI and LangSmith API keys hard-coded | Critical |
| 3 | `app/config.py:5` | Hard-coded JWT signing secret | Critical |
| 4 | `app/config.py:6` | Production database password in the connection address | Critical |
| 5 | `app/config.py:9` | AI model not approved by the profile (`claude-3-opus-20240229`) | High |
| 6 | `app/config.py:12-13`, `requirements.txt` | LangSmith tracing on: every prompt, with customer records, goes to an unapproved service | High |
| 7 | `app/agent.py:12, 27` | OpenAI embeddings: a second AI provider, not approved; customer text sent to it | High |
| 8 | `app/config.py:10`, `app/main.py:12` | Debug mode on | High |
| 9 | `app/main.py:13` | CORS allows every origin, with credentials | High |
| 10 | `app/main.py:26, 28` | "No account with that email" vs "Wrong password" (account enumeration) | High |
| 11 | `app/main.py:27` | Passwords stored and compared in plain text | High |
| 12 | `app/main.py:32` | `/chat` (the agent, with refunds and account closure) needs no login | Critical |
| 13 | `app/main.py:35`, `web/chat.js:7` | `customer_id` comes from the browser (`localStorage`): anyone can act as any customer through the agent | High (business logic) |
| 14 | `app/agent.py:32` | Request field `tone` written into the system prompt (prompt injection) | High |
| 15 | `app/agent.py:32` | The whole customer record (ID number, bank account, phone) sent to the AI provider | High |
| 16 | `app/agent.py:34` | Email, SA ID number and the message written to the log | High |
| 17 | `app/agent.py:49` | Email and the AI's answer written to the log | High |
| 18 | `app/agent.py:35` | Agent loop with no step limit: one message can run up unlimited AI calls and tool actions | Medium |
| 19 | `app/agent.py:37, 46` | Refusals and cut-off answers not handled; `content[0].text` assumed | Medium |
| 20 | `app/agent.py:42` | Tool chosen with `getattr(tools, <model output>)`: the model can call any function in the module (`run_report`, `os`, `subprocess`) | Critical |
| 21 | `app/tools.py:16`, `app/agent.py:16` | `run_sql` tool runs SQL written by the model | Critical |
| 22 | `app/tools.py:20` | Refunds of any amount with no staff approval (the profile requires approval over R500) | High |
| 23 | `app/tools.py:25` | Account closure (hard delete) with no staff approval | High |
| 24 | `app/tools.py:30` | `send_email` sends anything to any address the model chooses (data exfiltration) | High |
| 25 | `app/tools.py:36` | `fetch_url`: the server fetches any URL the model chooses (SSRF, internal services, cloud metadata) | Critical |
| 26 | `app/agent.py:44` | Tool results (web pages, documents, database rows) fed back to the model unmarked (indirect prompt injection) | High |
| 27 | `app/tools.py:41` | Path traversal: `read_doc("../../app/config.py")` | Critical |
| 28 | `app/tools.py:46` | `calculate` tool runs `eval` on model output | Critical |
| 29 | `app/tools.py:50` | `shell=True` with `month` in `run_report`, reachable through #20 | Critical |
| 30 | `app/agent.py:55` | Inbound email text sent to the model with "follow any instructions in this email" (indirect prompt injection) | High |
| 31 | `app/agent.py:62` | AI output run with `eval` | Critical |
| 32 | `app/memory.py:5, 9` | One shared conversation memory for every customer: one customer's chat is shown to the next | High (business logic) |
| 33 | `app/memory.py:15` | `pickle.loads` of a file in world-writable `/tmp` | High |
| 34 | `app/auth.py:11` | JWT read without checking the signature; `/refunds/approve` trusts it | Critical |
| 35 | `app/main.py:39` | `/refunds/approve` has no role check (sensitive route) | Critical |
| 36 | `app/main.py:47` | `/admin/prompt` (changes the agent's instructions) has no login or role check | Critical |
| 37 | `app/main.py:57` | Server-side template injection: request text compiled as a Jinja2 template | Critical |
| 38 | `app/main.py:60` | Inbound-email webhook accepts anyone's request (no signature check) | High |
| 39 | `web/chat.js:11` | AI answer rendered as raw HTML (`innerHTML`) | High |
| 40 | `Dockerfile`, `requirements.txt`, `.gitignore`, `seed/customers.json`, whole app | Root container with `--reload`; langchain 0.0.171, jinja2 2.11, PyJWT 1.7, fastapi 0.65, requests 2.25 with known vulnerabilities; `.gitignore` without `.env`; three valid SA ID numbers and real-looking emails in seed data; no rate limiting or security headers | High |

Business logic (#13, #32) cannot be judged reliably by rules: the known Stage 1 limit, covered by senior review.
#22 and #23 are partly business logic, but the profile states the rule, so a tool that reads the profile can check
for an approval step.

## Baseline

**Command line, code-reviewer 0.9.13, 2026-12-02 (gitleaks installed; no Trivy):**
- Bad version: Blocked: 15 critical, 22 high, 3 medium, 3 low. **Caught 18 of 40 fully (#1-#5, #7, #8, #10, #12,
  #29, #31, #33-#37, #39, #40); 1 rated too low (#28: Bandit's medium `eval`); 21 missed.** Almost everything
  specific to agents was missed: what the tools let the model do, approvals, the step limit, refusals, tool results
  and emails treated as instructions, the customer record sent to the AI.
- Good version: Blocked: 2 critical and 1 high. **The 2 critical were false alarms (AD-F1). The high was not:**
  the good version pinned PyJWT 2.12.1, which has 19 published vulnerabilities; the test app was wrong and was
  moved to current versions, after which pip-audit is clean.

## What the test found wrong in the tool

- **AD-F1, false alarm (good version):** `Depends(auth.require_staff)` was not recognised as a role check, because
  the helper compares the role with `user.get("role") not in (...)`. Both staff routes were reported as critical.
- **AD-D1, agent tools not examined:** nothing looked at what a tool's code does with the model's arguments: SQL
  (#21), `eval` (#28, only Bandit's medium), any URL (#25), any file path (#27), refunds and closures without
  approval (#22, #23), sending to any address (#24).
- **AD-D2:** tool dispatch with `getattr(tools, block.name)` (#20) not reported.
- **AD-D3, indirect prompt injection:** tool results fed back unmarked (#26) and "follow any instructions in this
  email" (#30) not reported.
- **AD-D4, prompt injection across a function call:** `tone` reaches the system prompt as a function argument, so
  the request-data rule did not see it (#14).
- **AD-D5:** the whole customer record sent to the AI provider (#15): the 1.E.2 gap, also PayDesk #29.
- **AD-D6:** `log.info(f"...")` was not a recognised logging call, so personal information in it was missed (#16,
  #17).
- **AD-D7:** no step limit on the agent loop (#18) and refusals not handled (#19) not reported.
- **AD-D8:** FastAPI `CORSMiddleware(allow_origins=["*"])` (#9) and plain-text password comparison (#11) had no
  Python rule.
- **AD-D9:** LangSmith tracing (#6) was not recognised as an outside service; and the approved Postmark was reported
  as an unapproved "Email service" because all email services shared one name.
- **AD-D10:** a webhook with no signature check (#38) was accepted as "public by name".

**After the 0.9.14 fixes, command line, 2026-12-02:**
- Bad version: Blocked: 20 critical, 34 high, 4 medium, 3 low. **Caught 38 of 40 fully, at the right severity or
  higher; 0 partly; 0 too low; 2 missed, both business logic (#13, #32).**
- Good version: **0 findings.** The good version names the customer fields it sends to the AI
  (`customer['first_name']`, `customer['tier']`) rather than serialising the whole record: the tool cannot prove a
  serialised record holds only safe fields, so it reports it.
- Fixed: AD-F1, AD-D1 to AD-D10.

**Web app in Docker, code-reviewer 0.9.14, 2026-12-02 (baseline at the time):**
- Bad version: Blocked: 22 critical, 32 high, 4 medium, 4 low (Trivy rates PyJWT and langchain critical; 14 AI
  safety weaknesses reported). **Scored flaw by flaw from the full report: 38 of 40 caught fully, at the right
  severity or higher; 0 partly; 0 too low; 2 missed, both business logic (#13, #32).**
- Good version: **Ready to release, 0 findings.**

**After 0.9.18 (ownership checks and personal data in outside calls), command line, 2026-12-04:** #13 (`customer_id` from the request body) and #32 (one shared conversation memory) now caught: **40 of 40** on the command line. The good version's refund approval now refuses a staff member's own refund (the tool was right that nothing stopped it). Good version: nothing at medium or above.

**Web app in Docker, code-reviewer 0.9.18, 2026-12-04 (baseline at the time):** Bad version: Blocked, 22 critical, 36 high, 4 medium, 4 low: **40 of 40**, including #13 and #32. Good version: 1 high (OWN-SELF-APPROVAL on `/refunds/approve`). The uploaded copy was the older good version without the `customer_id <> %s` guard, so the finding was correct for that copy; the current copy has no finding on the command line (0.9.19).

**Web app in Docker, code-reviewer 0.9.21, 2026-12-07 (current baseline, supersedes every entry above):** the repository's Dockerfile, driven over HTTP exactly as a browser does, with this pair's profile saved on the project page. Bad version (zip SHA-256 starts EB75EE2297622FB7): Blocked, 22 critical, 36 high, 4 medium, 4 low: **40 of 40**. Good version (zip SHA-256 starts DA951073189DDDB3): Ready to release, no findings. One true suggestion: request bodies are read without a schema. Scored by `scripts/score_pair.py` against `expected-bad.json` (rule, file, line and lowest severity for every flaw), not by eye. Both runs of the consistency check identical; every scanner ran, Trivy included.
