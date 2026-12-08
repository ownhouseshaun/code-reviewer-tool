# code-reviewer

One command that reviews any TForge project for security holes, leaked secrets, vulnerable libraries,
data protection and AI-governance gaps, and gives a clear result: **Ready to release**, **Not ready yet** (high issues to fix or give an owner), **Blocked** (critical issues) or **Incomplete** (a check could not run). The report follows the layout
of the manager's reviews: verdict, fix order, findings with evidence and fixes, what was and wasn't checked.

Status: **0.9.24**, Stage 1 (automated review, no AI): the command, an installed app (Windows, macOS, Linux) and a web app, all on one engine. See [docs/apps.md](docs/apps.md). Principles and roadmap: [docs/roadmap.md](docs/roadmap.md).

To add a rule, scanner or policy, see [docs/extending.md](docs/extending.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Run it

One command, in the project's folder:

```bash
code-reviewer
```

That is all. It reads the project profile (and asks a few questions to create one the first time), runs every
check, runs the AI review if the profile allows it, and writes two outputs to `review-output/`:

| Output | For | Contents |
|---|---|---|
| `review-summary.html` / `.md` | managers, project owners | Plain English, no code: the result, what must be fixed, threats and security concerns, what was checked, what is working well, what to improve even if it passed, what people still need to check, compliance, and what the review could not do |
| `review-technical.html` / `.md` | developers | Every finding with the code (line marked), what it means, the fix, a worked fix example in the project's language, the AI's fix when it ran, regulation clauses, where data goes |
| `review.json`, `review.sarif` | tools | The same findings for dashboards and code-review tools |

Exit code `0` = pass, `1` = fail, `2` = could not run, so the same command can stop a deploy.
Other forms: `code-reviewer /path/to/project`, `code-reviewer project.zip`, or a git URL with `--ref <branch>`.
The command prints each check as it finishes, and every two minutes names any check still running.

Install (Python 3.14 or newer):

```bash
uv venv -p 3.14 && . .venv/bin/activate && uv pip install -e '.[ai]'
```

Or with Docker, which also includes gitleaks and Trivy:

```bash
docker build -t code-reviewer .
```

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" code-reviewer
```

On Windows (Docker Desktop), folders shared into a container are read very slowly, so a large project can take
hours. Review its zip instead: the zip is unpacked inside the container and the review runs at full speed.

```bash
docker run --rm -v "$HOME\Downloads:/in:ro" -v "$HOME\cr-reports:/out" code-reviewer /in/project.zip --out /out/project --no-ai
```

## Project profile and project stages

Each project has a `.code-reviewer.yml` profile with what makes it different: stage (new or existing),
who can reach it, what personal data it handles, which AI providers, models and outside services are
approved, and extra sensitive routes. See [docs/profile.md](docs/profile.md).

- **New project:** strict from the first commit (fails from MED up); nothing can be parked. In the apps a new
  project starts with a project brief instead of a code upload: it points out what is missing, draws up a product and
  development plan with a dated timeline worked out from the features and the team, and fills in the profile. See [docs/apps.md](docs/apps.md#adding-a-project-new-or-existing).
- **Existing project:** strict by default (fails from MED up; from HIGH up only if the owner chooses "standard");
  the open problems are written to `known-issues-draft.json`. Give each an owner, plan and due date and save it as
  `.code-reviewer-baseline.json` to track them. BLOCKERs can never be parked.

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

Every report also has a **compliance summary** (findings mapped to POPIA, the EU AI Act and every clause and
Annex A control of ISO/IEC 42001:2023, ISO/IEC 27001:2022 and ISO 9001:2015) and a list of **checks a code review cannot do**, so a "Ready to release" result is never
mistaken for compliance.

## AI review (optional)

```bash
code-reviewer --ai-dry-run
```

```bash
code-reviewer            # runs the AI review when the profile has ai_review: true
```

The AI review asks Claude (`claude-opus-5-5` by default) to check each finding in context, explain it in plain
English, suggest a fix, and look for issues the scanners missed. Run `--ai-dry-run` first: it writes
`ai-payload.txt` with exactly what would be sent, and sends nothing.

| Safeguard | How |
|---|---|
| Nothing sensitive leaves | Secrets, keys, emails, phone numbers, SA ID numbers, card numbers and IPs are replaced with `[REDACTED:...]`. `.env`, key and credential files are never sent. |
| AI can't pass or fail a project | AI verdicts are shown beside findings; a "likely false alarm" never closes one. Issues only the AI raised are marked advisory and excluded from the gate. |
| Code can't steer the AI | The prompt treats code as untrusted data and the reply is forced into a fixed JSON shape. The evaluation includes a manipulation test. |
| Outages don't break deploys | If the AI is unreachable, unconfigured or declines, the step shows NOT RUN and the rest of the review stands. |

Connection: direct to Anthropic with `ANTHROPIC_API_KEY`, or through the ATLAS gateway with
`CODE_REVIEWER_AI_BASE_URL`. Direct calls use Anthropic's server-side refusal fallback; gateway calls don't
send beta parameters. `CODE_REVIEWER_AI_MODEL`, `CODE_REVIEWER_AI_EFFORT` (default `high`) and
`CODE_REVIEWER_AI_MAX_FILES` (default 12) control model, depth and cost.

Measure it against known answers before trusting it:

```bash
python scripts/eval_ai.py
```

## Exceptions and exclusions

- `.code-reviewer-baseline.json` in the project accepts a specific finding. Every entry needs
  `fingerprint` (from `report.json`), `rule_id`, `reason`, `owner` and `expires`. Expired or incomplete
  entries are ignored and reported. A known issue (the default) cannot cover a BLOCKER. An entry with
  `"kind": "false-alarm"` records a finding a person checked and found is not real (for example a made-up key in
  an old test file in git history); it can cover any severity, its reason is required, and every accepted false
  alarm is listed in both the summary and the technical report.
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
