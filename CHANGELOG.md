# Changelog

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
