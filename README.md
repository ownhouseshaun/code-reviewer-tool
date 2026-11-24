# code-reviewer

One command that reviews any TForge project for security holes, leaked secrets, vulnerable libraries,
data protection and AI-governance gaps, and gives a **PASS** or **FAIL**. The report follows the layout
of the manager's reviews: verdict, fix order, findings with evidence and fixes, what was and wasn't checked.

Status: **phase 2** (core scanners, report, gate, AI / privacy / data-flow rules, compliance summary). Plan: *Code Review Reviewer: Research and Plan*.

To add a rule, scanner or policy, see [docs/extending.md](docs/extending.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Run it

Needs Python 3.14 or newer.

```bash
uv venv -p 3.14 && . .venv/bin/activate && uv pip install -e '.[dev]'
```

```bash
code-reviewer scan /path/to/project
```

```bash
code-reviewer scan https://bitbucket.org/tforge/atlas.git --ref main
```

Reports go to `review-output/` as `report.html`, `report.md`, `report.json` and `report.sarif`.
Exit code `0` = pass, `1` = fail, `2` = could not run. Use the exit code to stop a deploy.

With every scanner installed (recommended, on the server):

```bash
docker build -t code-reviewer .
```

```bash
docker run --rm -v "$PWD:/work:ro" -v "$PWD/review-output:/out" code-reviewer scan /work --out /out
```

## The gate

| Rule | Default |
|---|---|
| Fails on | any open BLOCKER or HIGH finding (`--fail-at` to change) |
| Also fails if | a scanner crashes, or the secrets or Semgrep scan did not run |
| Never counts as passed | checks marked NOT RUN or NOT CHECKED |

## Checks

| Scanner | Finds | Needs |
|---|---|---|
| secrets | Committed keys and passwords; with gitleaks also the whole git history | gitleaks (falls back to detect-secrets) |
| semgrep | TForge rules in `src/code_reviewer/rules/semgrep/` (token in URL, login enumeration, SQL injection, base64 "encryption", plaintext key files, TLS off…) | semgrep |
| bandit | Python security issues | bandit |
| pip-audit / npm-audit | Known vulnerabilities in dependencies; unpinned versions | pip-audit / npm |
| trivy | Vulnerabilities in any language, Dockerfile and compose misconfiguration, restrictive licences | trivy |
| project-hygiene | Committed `.env`, `.gitignore` gaps, no tests, huge files, containers running as root, missing JS lock files, checksum-valid SA ID numbers | nothing |
| data-flows | Every outside service the code sends data to (AI providers, brokers, databases, hosting, telemetry) | nothing |
| AI rules | Prompt injection into system prompts, AI output executed or rendered as HTML (OWASP LLM01, LLM05) | semgrep |
| privacy rules | Personal data or credentials in logs, telemetry SDKs | semgrep |

Every report also has a **compliance summary** (findings mapped to POPIA, EU AI Act and ISO/IEC 42001 clauses,
checked against the texts in `policies/`) and a list of **checks a code review cannot do**, so a PASS is never
mistaken for compliance.

## Exceptions and exclusions

- `.code-reviewer-baseline.json` in the project accepts a specific finding. Every entry needs
  `fingerprint` (from `report.json`), `rule_id`, `reason`, `owner` and `expires`. Expired or incomplete
  entries are ignored and reported.
- `.code-reviewer-exclude` lists paths whose findings are dropped (for example deliberately insecure test
  fixtures). Exclusions are always printed in the report.

## Policies

`policies/` holds the laws and frameworks rules are checked against. TForge's own policies go in
`policies/tforge/` when approved; until then policy checks report NOT CHECKED. See `policies/README.md`.

## Known limits

- The gitleaks and trivy versions pinned in the Dockerfile were not verified from the build sandbox; check
  them against their release pages before the first build.
- Semgrep registry packs (`--semgrep-config p/default`) need access to semgrep.dev. Our own rules work offline.
- pip-audit only checks pinned (`==`) requirements; unpinned ones are reported as a finding.
