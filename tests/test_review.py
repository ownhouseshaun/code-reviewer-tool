"""Every planted flaw in the fixture must be caught, and the gate must never pass on missing coverage."""

import json
import os
import re
import shutil
import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest

from code_reviewer import report
from code_reviewer.cli import execute, main
from code_reviewer.models import ScannerResult, Severity, Status
from code_reviewer.scanners.base import Scanner

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_app"

PLANTED_TWINS = {"TF-JS-SQL-FROM-REQUEST", "TF-JS-SQL-TEMPLATE", "TF-PII-OBJECT-IN-LOGS-JS",
                 "TF-LOGIN-ENUMERATION-MESSAGE", "TF-AI-SYSTEM-PROMPT-FROM-ARG", "TF-AI-PERSONAL-RECORD-IN-PROMPT-JS",
                 "TF-JS-SQL-NAMES-FROM-KEYS", "TF-GO-SQL-SPRINTF"}  # report as their twin rule
PLANTED = {
    "TF-TOKEN-IN-URL", "TF-LOGIN-USER-ENUMERATION", "TF-SQL-STRING-BUILD", "TF-UNRESTRICTED-UPDATE-PATCH",
    "TF-WEAK-ENCODING-AS-ENCRYPTION", "TF-REQUESTS-VERIFY-FALSE", "TF-PLAINTEXT-SECRET-FILE",
    "TF-SILENT-EXCEPT", "TF-SQL-DYNAMIC-NAMES", "HYG-ENV-COMMITTED", "HYG-GITIGNORE-ENV", "HYG-NO-TESTS", "HYG-DOCKER-ROOT",
    "DEP-UNPINNED", "DEP-VULN-requests", "TF-DEBUG-ENABLED",
    "TF-JS-EVAL", "TF-JS-RAW-HTML", "TF-JS-SHELL-EXEC", "TF-JS-SQL-STRING-BUILD", "TF-JS-CORS-ANY-ORIGIN",
    "TF-JS-TOKEN-IN-LOCALSTORAGE", "TF-JS-INSECURE-RANDOM-TOKEN", "TF-JS-JWT-HARDCODED-SECRET", "TF-JS-TLS-OFF",
    "DEP-NO-LOCKFILE",
    "TF-AI-PROMPT-INJECTION", "TF-AI-PROMPT-INJECTION-JS", "TF-AI-OUTPUT-EXECUTED", "TF-AI-OUTPUT-AS-HTML",
    "TF-PII-IN-LOGS", "TF-PII-IN-LOGS-JS", "TF-PII-GET-IN-LOGS", "PII-SA-ID-NUMBER",
    "TF-PICKLE-FROM-REQUEST", "TF-YAML-UNSAFE-FROM-REQUEST", "TF-SHELL-FROM-REQUEST",
    "DATA-AI-BROKER", "TF-JS-ROUTE-NO-AUTH", "TF-TELEMETRY-SDK",
    "DATA-MULTIPLE-AI-PROVIDERS",
    "TF-JS-SSRF", "TF-JS-PATH-TRAVERSAL", "TF-JS-OPEN-REDIRECT", "TF-JS-PROTOTYPE-POLLUTION", "TF-JS-UNSAFE-DESERIALIZE",
    "TF-SSRF", "TF-PATH-TRAVERSAL", "TF-OPEN-REDIRECT",
    "TF-JS-JWT-ALG-NONE", "TF-JS-JWT-DECODE-AS-AUTH", "TF-JS-JWT-NO-EXPIRY", "TF-JS-COOKIE-NO-FLAGS",
    "TF-JS-WEAK-PASSWORD-HASH", "TF-JS-LOGIN-USER-ENUMERATION", "TF-NEXT-SOURCE-MAPS", "TF-NEXT-PUBLIC-SECRET",
    "TF-JWT-NO-VERIFY", "TF-JWT-NO-EXPIRY", "TF-COOKIE-NO-FLAGS", "TF-JS-SQL-DYNAMIC-NAMES", "TF-DB-URL-WITH-PASSWORD",
    "TF-JS-MASS-ASSIGNMENT",
    "TF-DJANGO-FIELDS-ALL", "TF-INSECURE-RANDOM-TOKEN", "TF-DJANGO-CSRF-EXEMPT", "TF-XXE", "TF-SSTI",
    "TF-TEMPLATE-SAFE", "TF-MARK-SAFE", "TF-UPLOAD-NO-VALIDATION", "TF-UPLOAD-READ-UNLIMITED",
    "DJANGO-ALLOWED-HOSTS-ANY", "DJANGO-WEAK-PASSWORD-HASHER", "DJANGO-SESSION-COOKIE-SECURE-OFF",
    "DJANGO-CORS-ALLOW-ALL", "DJANGO-DRF-OPEN-BY-DEFAULT", "DJANGO-MEDIA-UNDER-STATIC", "HYG-DOCKER-DEV-SERVER",
    "TF-AI-PERSONAL-RECORD-IN-PROMPT", "TF-AI-AGENT-NO-STEP-LIMIT", "TF-AI-REFUSAL-NOT-HANDLED",
    "TF-AI-TOOL-DISPATCH-GETATTR", "TF-AI-FOLLOW-UNTRUSTED-INSTRUCTIONS", "TF-CORS-ANY-ORIGIN",
    "TF-PLAINTEXT-PASSWORD-COMPARE", "AGENT-TOOL-RUNS-MODEL-INPUT", "AGENT-TOOL-FETCHES-ANY-URL",
    "AGENT-TOOL-PATH-FROM-MODEL", "AGENT-TOOL-NO-APPROVAL", "AGENT-TOOL-OPEN-RECIPIENT", "AGENT-TOOL-RESULTS-UNTRUSTED",
    "HYG-DOCKER-BUILD-IMAGE", "TF-DJANGO-VIEWSET-ALL-RECORDS", "TF-PII-TO-OUTSIDE-SERVICE", "TF-GO-SQL-FROM-REQUEST", "TF-GO-SHELL", "TF-GO-PATH-TRAVERSAL", "TF-GO-SSRF", "TF-GO-TLS-OFF", "TF-GO-DB-NO-TLS", "TF-GO-WEAK-PASSWORD-HASH", "TF-GO-INSECURE-RANDOM", "TF-GO-COOKIE-NO-FLAGS", "TF-GO-JWT-NO-EXPIRY", "TF-GO-JWT-NO-ALG-CHECK", "TF-GO-JWT-HARDCODED-SECRET", "TF-GO-PII-IN-LOGS", "TF-GO-ERROR-TO-CLIENT", "TF-GO-AUTH-ERROR-IGNORED", "TF-GO-MASS-ASSIGNMENT", "TF-GO-TEMPLATE-HTML", "TF-GO-OPEN-REDIRECT", "TF-GO-PPROF-EXPOSED", "TF-GO-CORS-ANY-ORIGIN", "TF-GO-SERVER-NO-TIMEOUTS", "TF-GO-UPLOAD-NO-LIMIT", "TF-GO-UPLOAD-WORLD-READABLE", "TF-GO-UPLOAD-PUBLIC-DIR",
}


@pytest.fixture(scope="module")
def fixture_review():
    review, _ = execute(FIXTURE, "fixture", [])
    return review


def test_every_planted_flaw_is_found(fixture_review):
    found = {f.rule_id for f in fixture_review.findings}
    assert PLANTED - found == set(), f"missed: {PLANTED - found}"


def test_secrets_are_blockers_and_masked(fixture_review):
    secrets = [f for f in fixture_review.findings if f.category == "secrets" and f.rule_id.startswith("SECRET-")]
    assert len(secrets) >= 2
    assert all(f.severity == Severity.BLOCKER for f in secrets)
    assert not any("Sup3rS3cretPassw0rd" in f.evidence for f in secrets)


def test_fixture_fails_the_gate(fixture_review):
    passed, _ = report.gate(fixture_review, Severity.HIGH)
    assert not passed


def test_no_duplicate_findings(fixture_review):
    keys = [(f.rule_id, f.file, f.line) for f in fixture_review.findings]
    assert len(keys) == len(set(keys))


def test_clean_project_passes(tmp_path):
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / "app.py").write_text("def add(a, b):\n    return a + b\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text("from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n")
    review, _ = execute(tmp_path, "clean", [])
    passed, reasons = report.gate(review, Severity.HIGH)
    assert passed, reasons


def test_crashed_scanner_fails_the_gate(tmp_path, monkeypatch):
    class Boom(Scanner):
        name, covers = "boom", "test"
        def scan(self, root):
            raise RuntimeError("tool crashed")
    r = Boom().execute(tmp_path)
    assert r.status == Status.FAILED
    from code_reviewer.models import Review
    review = Review("x", "y", "z", [r, ScannerResult("secrets", "", Status.RAN), ScannerResult("semgrep", "", Status.RAN)])
    passed, reasons = report.gate(review, Severity.HIGH)
    assert not passed and "boom" in reasons[0]


def test_required_scanner_missing_fails_the_gate():
    from code_reviewer.models import Review
    review = Review("x", "y", "z", [ScannerResult("secrets", "", Status.NOT_RUN, "not installed"),
                                     ScannerResult("semgrep", "", Status.RAN)])
    assert not report.gate(review, Severity.HIGH)[0]


def test_applicable_scanner_with_missing_tool_is_incomplete(tmp_path):
    """D6: a scanner that applies to the project but whose tool is absent must make the review Incomplete,
    not silently NOT RUN.  NpmAuditScanner has tool_required=True; a project with package-lock.json and no
    npm installed must return FAILED so the gate catches it."""
    from code_reviewer.scanners.deps import NpmAuditScanner
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion":2,"packages":{}}')
    scanner = NpmAuditScanner()
    if scanner.applies(tmp_path) and not __import__("shutil").which("npm"):
        result = scanner.execute(tmp_path)
        assert result.status == Status.FAILED, "missing npm on a JS project must be FAILED, not NOT_RUN"


def test_baseline_accepts_only_valid_unexpired_entries(tmp_path):
    (tmp_path / "app.py").write_text("import requests\nrequests.get('https://x', verify=False, timeout=3)\n")
    first, _ = execute(tmp_path, "t", [])
    target = next(f for f in first.findings if f.rule_id == "TF-REQUESTS-VERIFY-FALSE")
    future = (date.today() + timedelta(days=30)).isoformat()
    past = (date.today() - timedelta(days=1)).isoformat()
    (tmp_path / ".code-reviewer-baseline.json").write_text(json.dumps({"accepted": [
        {"fingerprint": target.fingerprint, "rule_id": target.rule_id, "reason": "test CA only",
         "owner": "Shaun", "expires": future},
        {"fingerprint": "deadbeef", "rule_id": "X", "reason": "r", "owner": "o", "expires": past},
        {"fingerprint": "cafe", "rule_id": "Y"},
    ]}))
    second, notes = execute(tmp_path, "t", [])
    assert target.fingerprint not in {f.fingerprint for f in second.findings}
    assert len(second.accepted) == 1
    assert any("expired" in n for n in notes) and any("missing" in n for n in notes)


def test_policy_checks_are_not_checked_without_tforge_policies(tmp_path):
    from code_reviewer.policy_register import rows
    (tmp_path / "tforge").mkdir()
    (tmp_path / "laws").mkdir()
    (tmp_path / "laws" / "something-new.pdf").write_bytes(b"%PDF new law")
    got = {r["file"]: r for r in rows(tmp_path)}
    assert got["tforge/"]["status"] == "NOT CHECKED"
    assert got["laws/something-new.pdf"]["status"] == "NOT MAPPED"      # never silently ignored


def test_every_document_given_to_the_reviewer_is_in_the_register():
    """Non-negotiable: a document added to policies/ without an entry fails the build."""
    from code_reviewer.engine import DEFAULT_POLICIES
    from code_reviewer.policy_register import rows
    unmapped = [r["file"] for r in rows(DEFAULT_POLICIES) if r["status"] == "NOT MAPPED"]
    assert unmapped == [], f"add these to policy_register.REGISTER: {unmapped}"
    files = {r["file"] for r in rows(DEFAULT_POLICIES)}
    assert any("popia" in f for f in files) and any("nist-ai-rmf-1.0" in f for f in files)


def test_organisational_duties_are_notifications_never_pass_or_fail(fixture_review):
    tech = report.markdown(fixture_review, Severity.HIGH, None, [])
    assert "Notification · POPIA s55" in tech and "- [ ]" not in tech
    assert "| people |" not in tech and "| notification |" in tech
    assert "## 6. Policies and documents applied" in tech


def test_cli_writes_all_reports_and_exit_code(tmp_path):
    code = main([str(FIXTURE), "--out", str(tmp_path)])
    assert code == 1
    for name in ("review-summary.md", "review-summary.html", "review-technical.md", "review-technical.html",
                 "review.json", "review.sarif"):
        assert (tmp_path / name).stat().st_size > 0
    sarif = json.loads((tmp_path / "review.sarif").read_text())
    assert sarif["runs"][0]["results"]


def test_every_tforge_rule_has_a_planted_example():
    import re
    rules_dir = Path(__file__).parents[1] / "src" / "code_reviewer" / "rules" / "semgrep"
    ids = {m for f in rules_dir.glob("*.yml") for m in re.findall(r"id: (TF-[A-Z0-9-]+)", f.read_text())}
    assert ids - PLANTED - PLANTED_TWINS == set(), f"rules without a planted example: {ids - PLANTED}"


def test_report_json_has_schema_version(fixture_review):
    assert json.loads(report.to_json(fixture_review, Severity.HIGH))["schema_version"] == report.SCHEMA_VERSION


def test_obvious_false_alarms_are_set_aside_and_listed(fixture_review):
    flagged = {(f.file, f.line) for f in fixture_review.findings if f.rule_id.startswith("SECRET-")}
    src = (FIXTURE / "app.py").read_text().splitlines()
    bad_key_line = next(i for i, l in enumerate(src, 1) if '"bad-key"' in l)
    pattern_line = next(i for i, l in enumerate(src, 1) if "BEGIN RSA PRIVATE KEY" in l)
    assert ("app.py", bad_key_line) not in flagged and ("app.py", pattern_line) not in flagged
    secrets = next(r for r in fixture_review.results if r.name == "secrets")
    assert "false alarm" in secrets.detail  # set aside, but never silently
    assert any(f.rule_id == "SECRET-aws-access-key" for f in fixture_review.findings)  # real ones still caught


def test_safe_sql_patterns_are_not_flagged(fixture_review):
    src = (FIXTURE / "server.js").read_text().splitlines()
    safe_line = next(i for i, l in enumerate(src, 1) if "quote(tbl)" in l)
    sql = [f for f in fixture_review.findings if f.rule_id == "TF-JS-SQL-STRING-BUILD"]
    assert sql and all(f.line != safe_line for f in sql)


def test_semgrep_findings_carry_real_code_as_evidence(fixture_review):
    sg = [f for f in fixture_review.findings if f.tool == "semgrep"]
    assert sg and all(f.evidence and "requires login" not in f.evidence for f in sg)


def test_data_destinations_inventory(fixture_review):
    inv = {d["service"] for r in fixture_review.results for d in r.inventory}
    assert {"Anthropic", "OpenAI", "OpenRouter (AI broker)", "Analytics"} <= inv


def test_report_has_compliance_and_checklist(fixture_review):
    md = report.markdown(fixture_review, Severity.HIGH, None, [])
    assert "## 5. Compliance summary" in md and "POPIA s19" in md
    assert "Notifications: what a code review cannot check" in md and "**Notification · POPIA s72:**" in md
    assert "## 4. Where data goes" in md


def _with_check_digit(first12: str) -> str:
    """Builds a checksum-valid test number at run time, so no valid ID is ever written in this repo."""
    from code_reviewer.scanners.hygiene import _luhn
    return next(first12 + str(d) for d in range(10) if _luhn(first12 + str(d)))


def test_sa_id_rule_ignores_numbers_that_fail_the_checksum(tmp_path):
    valid = _with_check_digit("900101580008")
    invalid = valid[:-1] + str((int(valid[-1]) + 1) % 10)
    (tmp_path / "a.ts").write_text(f"const fake = '{invalid}';\nconst real = '{valid}';\n")
    review, _ = execute(tmp_path, "t", [])
    ids = [f for f in review.findings if f.rule_id == "PII-SA-ID-NUMBER"]
    assert [f.line for f in ids] == [2] and valid not in ids[0].evidence


def test_public_routes_are_not_flagged_as_missing_auth(fixture_review):
    src = (FIXTURE / "server.js").read_text().splitlines()
    health = next(i for i, l in enumerate(src, 1) if '"/health"' in l)
    assert all(f.line != health for f in fixture_review.findings if f.rule_id == "TF-JS-ROUTE-NO-AUTH")


def test_technical_report_shows_code_and_fixes(fixture_review):
    md = report.markdown(fixture_review, Severity.HIGH, None, [])
    assert "```javascript" in md and "```python" in md
    assert "**Example of the fix:**" in md and "requireAdmin" in md
    assert ">  " in md or "> " in md  # the finding's own line is marked in the code context


def test_reports_never_print_the_secrets_they_found(tmp_path):
    main([str(FIXTURE), "--out", str(tmp_path), "--no-ai"])
    planted = re.findall(r'DB_PASSWORD = "([^"]+)"', (FIXTURE / "app.py").read_text())
    planted += re.findall(r"^SECRET_KEY=(\S+)", (FIXTURE / ".env").read_text(), re.M)
    assert planted
    for name in ("review-summary.md", "review-technical.md", "review.json", "review.sarif"):
        text = (tmp_path / name).read_text()
        assert not any(p in text for p in planted), name


def test_prose_under_a_secret_sounding_key_is_not_a_secret(tmp_path):
    (tmp_path / "msgs.py").write_text('MESSAGES = {\n    "secrets": "Anyone with a copy of the code could use the keys.",\n}\n')
    review, _ = execute(tmp_path, "t", [])
    assert not any(f.rule_id.startswith("SECRET-") for f in review.findings)


def test_tool_caches_are_never_reviewed(tmp_path):
    """A developer who runs ruff gets a .ruff_cache folder whose CACHEDIR.TAG holds a fixed 32-character signature.
    It was reported as a committed secret (BLOCKER) in 0.9.24 testing; caches are tool output, like .pytest_cache."""
    (tmp_path / "app.py").write_text("def f():\n    return 1\n")
    for cache in (".ruff_cache", ".pytest_cache", ".mypy_cache"):
        (tmp_path / cache).mkdir()
        (tmp_path / cache / "CACHEDIR.TAG").write_text(
            "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag.\n")
    review, _ = execute(tmp_path, "t", [])
    assert not any(f.rule_id.startswith("SECRET-") for f in review.findings), [f.file for f in review.findings]
    # The same signature outside a cache folder is still reported: nothing is waved through by its value.
    (tmp_path / "config.txt").write_text("Signature: 8a477f597d28d172789f06886806bc55\n")
    review, _ = execute(tmp_path, "t", [])
    assert any(f.rule_id.startswith("SECRET-") and f.file == "config.txt" for f in review.findings)


def test_test_files_in_subfolders_count_as_tests(tmp_path):
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "app.py").write_text("def f():\n    return 1\n")
    (tmp_path / "svc" / "test_app.py").write_text("def test_f():\n    assert True\n")
    review, _ = execute(tmp_path, "t", [])
    assert not any(f.rule_id == "HYG-NO-TESTS" for f in review.findings)


def test_raw_sql_from_request_is_found_every_time(tmp_path):
    """AEGIS showed taint analysis can silently time out in big files. The pattern twin must always fire."""
    body = "\n".join(f"function helper{n}(a) {{ return a + {n}; }}" for n in range(300))
    (tmp_path / "server.js").write_text(body + """
app.post('/run', requireAdmin, async (req, res) => {
  const { sql } = req.body;
  const { rows } = await pool.query(sql);
  res.json(rows);
});
""")
    lines = []
    for _ in range(3):
        review, _ = execute(tmp_path, "t", [])
        lines.append(sorted(f.line for f in review.findings if f.rule_id == "TF-JS-SQL-STRING-BUILD"))
    assert lines[0] and lines.count(lines[0]) == 3, lines


def test_unwritable_report_folder_gives_a_clear_message(tmp_path, capsys):
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        if os.access(locked, os.W_OK):  # running as root: permissions don't apply
            pytest.skip("permission checks don't apply to root")
        assert main([str(FIXTURE), "--out", str(locked / "out"), "--no-ai"]) == 2
        assert "Cannot write the reports" in capsys.readouterr().err
    finally:
        locked.chmod(0o700)


# --- regressions from the first real web-app run (AEGIS, 2026-11-26) ------------------------------------

def test_html_report_keeps_line_breaks_in_code():
    html_out = report.to_html("```python\nline_one = 1\nline_two = 2\n```", "t")
    assert "line_one = 1\nline_two = 2" in html_out


def test_obvious_placeholder_secrets_are_set_aside():
    from code_reviewer.scanners.secrets import _placeholder_secret
    assert _placeholder_secret("text: 'Connect using api_key=sk-prod-" + "a1b2c3d4e5f6g7h8 to fetch'")
    assert not _placeholder_secret("api_key=" + "Zq8" + "Lm2Vx9Rt4Wp7Ns3K")


def test_unapproved_models_are_grouped_and_domains_ignored(tmp_path):
    from code_reviewer import profile
    (tmp_path / ".code-reviewer.yml").write_text(profile.render(dict(
        name="x", owner="o", description="", stage="existing", exposure="internal", users="staff", personal="n",
        special="n", children="n", financial="n", cards="n", regions="ZA", uses_ai="y", providers="Anthropic",
        models="claude-opus-5-5", ai_review="n", services="Anthropic")))
    (tmp_path / "models.ts").write_text("\n".join(f"const m{i} = '{m}';" for i, m in enumerate(
        ["openai/gpt-4o", "openai/gpt-4o-mini", "google/gemini-2.0-flash-001", "claude-opus-5-5"])) +
        "\nconst HOSTS = { 'llama-api.com': 'Meta' };\n")
    (tmp_path / "more.ts").write_text("const a = 'openai/gpt-4o';\n")
    # Product, package and route names that start like a model are not models (all seen in a real project).
    (tmp_path / "names.ts").write_text("\n".join(f"const n{i} = '{n}';" for i, n in enumerate(
        ["claude-code", "deepseek-harness", "deepseek-official", "deepseek-harness-sdk-runtime",
         "web/deepseek-search-llm-request", "deepseek-harness-runtime.json", "deepseek-llm-api-extensions"])))
    review, _ = execute(tmp_path, "t", [])
    models = [f for f in review.findings if f.rule_id == "PROFILE-UNAPPROVED-MODEL"]
    titles = sorted(f.title for f in models)
    assert len(models) == 3, titles  # one per model, however many files name it
    assert any("openai/gpt-4o (named in 2 places)" in t for t in titles)
    assert not any(x in " ".join(titles) for x in ("llama-api", "claude-opus-5-5", "claude-code", "harness", "official"))


def test_atlas_false_alarms_stay_quiet(tmp_path):
    """Patterns from the first ATLAS review that were wrongly reported as problems."""
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
    (tmp_path / "package.json").write_text('{"name": "root"}')
    pkg = tmp_path / "packages" / "storage"
    (pkg / "src").mkdir(parents=True)
    (pkg / "package.json").write_text('{"name": "storage"}')
    (pkg / "src" / "schema.ts").write_text(
        "export function setup(db: any, mode: string) {\n  db.exec(`PRAGMA journal_mode = ${mode}`)\n}\n")
    (pkg / "src" / "view.ts").write_text("export function clear(el: any) { el.innerHTML = '' }\n")
    snaps = tmp_path / "snapshots" / "session" / "text-turn"
    snaps.mkdir(parents=True)
    (snaps / "session.jsonl").write_text("\n".join('{"type": "turn", "n": %d}' % i for i in range(40)))
    review, _ = execute(tmp_path, "t", [])
    ids = {f.rule_id for f in review.findings}
    assert "DEP-NO-LOCKFILE" not in ids          # the workspace lock file at the top covers every package
    assert "TF-JS-SHELL-EXEC" not in ids         # db.exec runs SQL, not a shell
    assert "TF-JS-RAW-HTML" not in ids           # clearing a node with '' cannot carry an attack
    assert "DATA-DUMP-COMMITTED" not in ids      # a recorded test snapshot with no personal details


def test_test_code_findings_never_fail_a_review(tmp_path):
    t = tmp_path / "tests"
    t.mkdir()
    (t / "loader.spec.ts").write_text("export const run = (code: string) => new Function(code)()\n")
    review, _ = execute(tmp_path, "t", [])
    hits = [f for f in review.findings if f.rule_id == "TF-JS-EVAL"]
    assert hits and all(f.severity == Severity.LOW and f.title.endswith("(test code)") for f in hits)


def test_redaction_keeps_hyphenated_names():
    from code_reviewer.ai.redact import redact
    for name in ("2026-08-24-browser-token-authentication.md", "packages/e2b/subprocess-e2b/package.json",
                 "deepseek-harness-sdk-runtime-linux-arm64"):
        assert redact(name)[0] == name
    fake = "q8Zr3kLm" + "9XvB2nTw" + "7YpA4sDf" + "6GhJ1cVe"  # built at run time so no token sits in the file
    assert "[REDACTED" in redact(f"token = '{fake}'")[0] and "[REDACTED" in redact(f"x {fake} y")[0]


def test_trivy_versions_are_grouped():
    from code_reviewer.scanners.deps import _fix_version
    assert _fix_version("7.28.0", ["6.29.1, 7.30.1, 8.12.2", "7.29.0, 8.9.0", "7.29.1, 8.10.2"]) == "7.30.1"
    assert _fix_version("1.29.0", ["1.31.0", "1.32.0"]) == "1.32.0"


def test_file_hash_manifests_are_not_secrets():
    from code_reviewer.scanners.secrets import _file_hash
    assert _file_hash("docs/api-gateway.md: " + "9b1c4f0e" * 5)
    assert not _file_hash("api_key: " + "9b1c4f0e" * 5)


def test_compliance_table_and_coverage_agree(fixture_review):
    from code_reviewer import standards
    md = report.markdown(fixture_review, Severity.HIGH, None, [])
    cov = {f"{c['standard']}-{c['id']}": c for c in standards.coverage(fixture_review)}
    for code in ("ISO27001-A.8.3", "ISO27001-A.8.28", "ISO27001-A.5.17"):
        n = cov[code]["findings"]
        label = report.CLAUSES[code][0]
        line = next(l for l in md.splitlines() if l.startswith(f"| {label} |"))
        assert (f"{n} finding(s)" in line) if n else ("No issues found" in line), (code, n, line)


def test_basic_auth_headers_are_not_base64_storage(tmp_path):
    """Encoding "user:token" builds an HTTP Basic login header; storing a secret as base64 is still flagged."""
    (tmp_path / "auth.py").write_text(
        "import base64\n"
        "def header(user, token):\n    return 'Basic ' + base64.b64encode(f'{user}:{token}'.encode()).decode()\n"
        "def store(db, api_token):\n    db.save(base64.b64encode(api_token.encode()))\n")
    review, _ = execute(tmp_path, "t", [])
    lines = sorted(f.line for f in review.findings if f.rule_id == "TF-WEAK-ENCODING-AS-ENCRYPTION")
    assert lines == [5]


def test_result_wording_is_graded():
    from code_reviewer import report
    c = lambda b=0, h=0, m=0: {"BLOCKER": b, "HIGH": h, "MED": m, "LOW": 0}  # noqa: E731
    assert report.verdict(True, [], c(m=3), Severity.HIGH)["title"] == "Ready to release"
    v = report.verdict(False, ["2 open"], c(h=2), Severity.HIGH)
    assert v["title"] == "Not ready yet" and v["colour"] == "warn" and "owner" in v["line"]
    v = report.verdict(False, ["3 open"], c(b=1, h=2), Severity.HIGH)
    assert v["title"] == "Blocked" and "1 critical" in v["line"] and "2 more" in v["line"]
    assert report.verdict(False, ["scanner `x` failed"], c(), Severity.HIGH)["title"] == "Incomplete"
    # strict projects stop at MED too: medium issues alone are "Not ready yet", never "Blocked"
    assert report.verdict(False, ["1 open"], c(m=1), Severity.MED)["title"] == "Not ready yet"


def test_old_reviews_get_the_new_wording():
    from code_reviewer.app.server import verdict_of
    assert verdict_of({"passed": True, "counts": {}})["title"] == "Ready to release"
    assert verdict_of({"passed": False, "counts": {"BLOCKER": 2}})["title"] == "Blocked"
    assert verdict_of({"passed": False, "counts": {"BLOCKER": 0, "HIGH": 3}})["title"] == "Not ready yet"


def test_pip_audit_reads_pyproject_and_lock_files(tmp_path):
    from code_reviewer.scanners.deps import PipAuditScanner
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["requests>=2", "flask==3.0.0"]\n'
        '[project.optional-dependencies]\napp = ["demo[extra]", "jinja2~=3.1"]\n')
    declared = PipAuditScanner._declared(tmp_path / "pyproject.toml")
    assert declared == ["requests>=2", "flask==3.0.0", "jinja2~=3.1"]     # the project itself is left out
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "demo"\nversion = "0.1"\nsource = { editable = "." }\n\n'
        '[[package]]\nname = "requests"\nversion = "2.32.3"\nsource = { registry = "https://pypi.org/simple" }\n')
    assert PipAuditScanner._locked(tmp_path / "uv.lock") == ["requests==2.32.3"]
    assert PipAuditScanner().applies(tmp_path)


def test_upgrade_advice_stays_on_the_installed_line():
    from code_reviewer.scanners.deps import _fix_version
    # mcp 1.29.0: every advisory is fixed in 1.30.0 and 2.2.0; 2.x would break Semgrep
    assert _fix_version("1.29.0", ["1.30.0, 2.2.0"] * 5) == "1.30.0"


def test_cli_reviews_a_zip_and_shows_progress(tmp_path, capsys):
    """The command takes a zip directly (unpacked into its own temp folder, like the web app) and prints
    each check as it finishes, so a long review never looks frozen."""
    import zipfile
    z = tmp_path / "app.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for p in FIXTURE.rglob("*"):
            if p.is_file():
                zf.write(p, "vulnerable_app-main/" + p.relative_to(FIXTURE).as_posix())
    code = main([str(z), "--out", str(tmp_path / "out"), "--no-ai"])
    printed = capsys.readouterr().out
    assert code == 1
    assert "Unpacking the zip safely" in printed and "semgrep: RAN" in printed and "Writing the reports" in printed
    assert re.search(r"\[\s*\d+m \d\ds\] Running \d+ checks", printed)
    data = json.loads((tmp_path / "out" / "review.json").read_text())
    assert any(f["rule_id"].startswith("SECRET-") for f in data["findings"])


def test_cli_rejects_a_missing_zip(tmp_path):
    assert main([str(tmp_path / "nope.zip"), "--out", str(tmp_path / "out")]) == 2


def test_heartbeat_names_checks_still_running():
    import time as _t
    from code_reviewer import engine

    class Slow(Scanner):
        name, covers = "slow-check", "test"

        def scan(self, root):
            _t.sleep(2.5)
            return ScannerResult(self.name, self.covers, Status.RAN, "ok")
    lines: list[str] = []
    orig = engine.default_scanners
    engine.default_scanners = lambda *_a, **_k: [Slow()]
    try:
        engine.execute(FIXTURE, "x", [], None, lines.append, heartbeat=1)
    finally:
        engine.default_scanners = orig
    assert any(l.startswith("  still running: slow-check") for l in lines)


def test_issue_groups_only_say_not_approved_for_approval_findings():
    """With empty approved lists nothing is 'not approved'; several providers is a data-sharing issue."""
    from code_reviewer.models import Finding
    fs = [Finding("DATA-MULTIPLE-AI-PROVIDERS", Severity.HIGH, "t", "a", None, "built-in", category="data-egress"),
          Finding("PROFILE-UNAPPROVED-SERVICE", Severity.HIGH, "t", "a", None, "built-in", category="data-egress"),
          Finding("PROFILE-AI-UNDECLARED", Severity.HIGH, "t", "a", None, "built-in", category="ai-provider")]
    names = [n for _, n in report.groups(fs, Severity.HIGH)]
    assert "data sent to outside services" in names
    assert "outside services the profile has not approved" in names
    assert "AI use the profile does not declare" in names


def test_analysis_limits_are_coverage_notes_not_issues(tmp_path):
    """Time limits depend on how busy the machine is; they must never change the counts."""
    out = tmp_path / "out"
    main([str(FIXTURE), "--out", str(out), "--no-ai"])
    data = json.loads((out / "review.json").read_text())
    assert not any(f["rule_id"] == "ANALYSIS-INCOMPLETE" for f in data["findings"])
    cov = data["coverage"]
    assert any(r["language"] == "Python" and "Python security (bandit)" in r["checked_by"] for r in cov["languages"])
    assert any(r["language"] == "JavaScript" for r in cov["languages"])
    tech = (out / "review-technical.md").read_text()
    assert "### Coverage: what was analysed" in tech and "**Code reviewed:**" in tech
    assert "**Code reviewed:**" in (out / "review-summary.md").read_text()


def test_languages_without_rules_are_named_as_gaps(tmp_path):
    (tmp_path / "main.rs").write_text("fn main() {}\n")
    out = tmp_path / "out"
    main([str(tmp_path), "--out", str(out), "--no-ai"])
    cov = json.loads((out / "review.json").read_text())["coverage"]
    rust = next(r for r in cov["languages"] if r["language"] == "Rust")
    assert "no code-pattern rules for Rust" in rust["gap"]
    assert "No code-pattern rules exist yet for Rust" in (out / "review-summary.md").read_text()


def test_accuracy_benchmark_is_current_and_perfect():
    """Every TForge rule catches its planted flaw and stays silent on its safe twin. The shipped result must
    match a fresh measurement, so the accuracy line in reports is never out of date."""
    from code_reviewer import benchmark
    fresh = benchmark.measure()
    assert fresh["missed"] == [], f"rules that missed their planted flaw: {fresh['missed']}"
    assert fresh["false_alarms"] == 0, f"false alarms on safe code: {fresh['false_alarm_details']}"
    saved = benchmark.load()
    assert saved and {k: saved[k] for k in ("rules", "caught", "false_alarms")} == \
        {k: fresh[k] for k in ("rules", "caught", "false_alarms")}, "run: python -m code_reviewer.benchmark --write"


def test_sql_with_parameterised_values_and_built_names_is_high_until_checked(tmp_path):
    """Seen in a real review: only column names were built in, every value was a parameter. That is a 'check the
    names against a list' issue. The review cannot prove no caller passes a name from a request, so it is HIGH
    (never 'safe' on an assumption). Values built into the text stay BLOCKER."""
    (tmp_path / "db.py").write_text(
        "def f(c, fields, rid, name):\n"
        "    cols = ', '.join(f'{k}=?' for k in fields)\n"
        "    c.execute(f'UPDATE runs SET {cols} WHERE id=?', (*fields.values(), rid))\n"
        "    c.execute(f\"SELECT * FROM t WHERE name = '{name}' AND id = ?\", (rid,))\n")
    out = tmp_path / "out"
    main([str(tmp_path), "--out", str(out), "--no-ai"])
    found = {(f["rule_id"], f["line"], f["severity"]) for f in json.loads((out / "review.json").read_text())["findings"]
             if f["rule_id"].startswith("TF-SQL")}
    assert ("TF-SQL-DYNAMIC-NAMES", 3, "HIGH") in found and ("TF-SQL-STRING-BUILD", 4, "BLOCKER") in found
    assert not any(r == "TF-SQL-STRING-BUILD" and line == 3 for r, line, _ in found)


def test_plain_urls_are_not_redacted_but_secrets_still_are():
    from code_reviewer.ai.redact import redact
    text = 'TOKEN_URL = "https://identity.xero.com/connect/token"\nAPI_TOKEN = "' + "ab12" * 8 + '"\n' \
           'AUTH_URL = "https://x.example.com/cb?code=' + "zz99" * 6 + '"'
    out, _ = redact(text)
    assert "https://identity.xero.com/connect/token" in out
    assert "ab12ab12" not in out and "zz99zz99" not in out


def test_every_review_runs_twice_and_identical_runs_pass(tmp_path, monkeypatch):
    monkeypatch.delenv("CODE_REVIEWER_CONSISTENCY_RUNS", raising=False)
    out = tmp_path / "out"
    main([str(FIXTURE), "--out", str(out), "--no-ai"])
    data = json.loads((out / "review.json").read_text())
    check = next(s for s in data["scanners"] if s["name"] == "consistency-check")
    assert check["status"] == "RAN" and check["detail"].startswith("both runs identical")
    assert "Consistency: the whole review ran twice" in (out / "review-summary.md").read_text()


def test_runs_that_differ_make_the_review_incomplete_and_keep_everything(tmp_path, monkeypatch):
    from code_reviewer import engine
    from code_reviewer.models import Finding
    monkeypatch.delenv("CODE_REVIEWER_CONSISTENCY_RUNS", raising=False)
    real, calls = engine.execute, []

    def flaky(*a, **k):
        review, notes = real(*a, **k)
        calls.append(1)
        if len(calls) == 2:   # the second run sees one extra finding
            review.results[0].findings.append(Finding("TF-FLAKY", Severity.LOW, "flaky", "app.py", 1, "test"))
        return review, notes
    monkeypatch.setattr(engine, "execute", flaky)
    (tmp_path / "app.py").write_text("x = 1\n")
    outcome = engine.run_review(tmp_path, "t", tmp_path / "out", None, ai=False)
    assert len(calls) == 2 and outcome.verdict["key"] == "incomplete"
    assert "two results differ" in outcome.verdict["line"]
    data = json.loads((tmp_path / "out" / "review.json").read_text())
    flaky_f = [f for f in data["findings"] if f["rule_id"] == "TF-FLAKY"]
    assert flaky_f and "only one of the two runs" in flaky_f[0]["title"]          # nothing dropped
    assert next(s for s in data["scanners"] if s["name"] == "consistency-check")["status"] == "FAILED"


def test_switched_off_consistency_check_is_stated(tmp_path):
    out = tmp_path / "out"
    main([str(FIXTURE), "--out", str(out), "--no-ai"])
    check = next(s for s in json.loads((out / "review.json").read_text())["scanners"] if s["name"] == "consistency-check")
    assert check["status"] == "NOT RUN" and "ran once" in check["detail"]


def _f(rule, file="app.py", line=1, sev=Severity.HIGH, tool="x", category="security"):
    from code_reviewer.models import Finding
    return Finding(rule_id=rule, severity=sev, title=rule, file=file, line=line, tool=tool, category=category)


def test_bandit_finding_about_a_different_flaw_on_a_nearby_line_is_kept():
    """D7: a shell-command rule on line 58 must not hide Bandit's predictable-/tmp-file finding on the same line."""
    from code_reviewer.engine import _merge_overlaps
    semgrep = ScannerResult("semgrep", "", Status.RAN, "", [_f("TF-SHELL-FROM-REQUEST", line=58, sev=Severity.BLOCKER)])
    bandit = ScannerResult("bandit", "", Status.RAN, "", [_f("BANDIT-B602", line=58), _f("BANDIT-B108", line=58, sev=Severity.MED)])
    _merge_overlaps([semgrep, bandit])
    assert [f.rule_id for f in bandit.findings] == ["BANDIT-B108"]


def test_one_unprotected_route_is_one_finding():
    """D9: the profile's sensitive-route rule and the general route rule report the same route once."""
    from code_reviewer.engine import _merge_overlaps
    semgrep = ScannerResult("semgrep", "", Status.RAN, "", [
        _f("TF-PROJECT-ROUTE-NO-AUTH", "web/server.js", 12, Severity.BLOCKER),
        _f("TF-JS-ROUTE-NO-AUTH", "web/server.js", 12, Severity.BLOCKER),
        _f("TF-JS-ROUTE-NO-AUTH", "web/server.js", 30, Severity.BLOCKER)])
    _merge_overlaps([semgrep])
    assert sorted((f.rule_id, f.line) for f in semgrep.findings) == [
        ("TF-JS-ROUTE-NO-AUTH", 30), ("TF-PROJECT-ROUTE-NO-AUTH", 12)]


def test_same_vulnerable_library_from_two_tools_is_one_finding_at_the_stricter_severity():
    """D10: pip-audit and Trivy both report requests; one finding remains, at the stricter of the two."""
    from code_reviewer.engine import _merge_overlaps
    pip = ScannerResult("pip-audit", "", Status.RAN, "", [
        _f("DEP-VULN-requests", "requirements.txt", None, Severity.BLOCKER, "pip-audit", "dependencies"),
        _f("DEP-VULN-flask", "requirements.txt", None, Severity.HIGH, "pip-audit", "dependencies")])
    trivy = ScannerResult("trivy", "", Status.RAN, "", [
        _f("DEP-requests@2.19.0", "requirements.txt", None, Severity.HIGH, "trivy", "dependencies"),
        _f("DEP-lodash@4.17.15", "web/package-lock.json", None, Severity.HIGH, "trivy", "dependencies")])
    _merge_overlaps([pip, trivy])
    assert [f.rule_id for f in pip.findings] == ["DEP-VULN-flask"]
    kept = next(f for f in trivy.findings if f.rule_id.startswith("DEP-requests"))
    assert kept.severity == Severity.BLOCKER and kept.tool == "trivy+pip-audit" and "pip-audit" in kept.title
    assert "merged" in pip.detail


def test_secrets_check_runs_both_tools_and_keeps_what_either_finds(monkeypatch, tmp_path):
    """D8: with gitleaks installed, detect-secrets still runs; a secret only one of them finds is reported."""
    from code_reviewer.scanners import secrets
    sc = secrets.SecretsScanner()
    monkeypatch.setattr(secrets, "find_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sc, "_gitleaks", lambda root: ScannerResult("secrets", "", Status.RAN, "", [
        _f("SECRET-aws", "app/config.py", 9, Severity.BLOCKER, "gitleaks", "secrets")]))
    monkeypatch.setattr(sc, "_detect_secrets", lambda root: ScannerResult("secrets", "", Status.RAN, "", [
        _f("SECRET-keyword", "app/config.py", 7, Severity.BLOCKER, "detect-secrets", "secrets"),
        _f("SECRET-entropy", "app/config.py", 9, Severity.BLOCKER, "detect-secrets", "secrets")]))
    result = sc.scan(tmp_path)
    assert sorted((f.line, f.tool) for f in result.findings) == [(7, "detect-secrets"), (9, "gitleaks")]


def test_summary_counts_merged_findings_for_every_tool_that_found_them():
    """D11: after pip-audit's finding is merged into Trivy's, pip-audit must not read 'Passed: nothing found'."""
    from code_reviewer import summary
    from code_reviewer.engine import _merge_overlaps
    from code_reviewer.models import Review
    pip = ScannerResult("pip-audit", "", Status.RAN, "", [
        _f("DEP-VULN-requests", "requirements.txt", None, Severity.HIGH, "pip-audit", "dependencies")])
    trivy = ScannerResult("trivy", "", Status.RAN, "", [
        _f("DEP-requests@2.19.0", "requirements.txt", None, Severity.HIGH, "trivy", "dependencies")])
    _merge_overlaps([pip, trivy])
    text = summary.write(Review("x", "y", "z", [pip, trivy]), False, [], None, Severity.MED)
    row = next(line for line in text.splitlines() if line.startswith("| Known security holes in Python libraries"))
    assert "Passed: nothing found" not in row and "1 issue found" in row
    # The "working well" list uses the same count: pip-audit found an issue, so it is never "nothing found".
    assert "Nothing found for: known security holes in python libraries" not in text


def test_working_well_never_lists_the_consistency_check_or_a_raw_scanner_name():
    """0.9.18 web run: 'Nothing found for: consistency ...' and 'Nothing found for: agent-tools' in the summary."""
    from code_reviewer import summary
    from code_reviewer.models import Review
    results = [ScannerResult("agent-tools", "What each tool an AI agent can call lets the model do", Status.RAN, ""),
               ScannerResult("consistency-check", "", Status.RAN, "both runs identical")]
    text = summary.write(Review("x", "y", "z", results), True, [], None, Severity.MED)
    assert "Nothing found for: agent-tools" not in text
    assert "Nothing found for: consistency" not in text
    assert "Nothing found for: what each tool an ai agent can call lets the model do." in text


def test_placeholder_password_in_a_connection_address_is_set_aside(tmp_path):
    """PD-F1: postgres://user:change-me@localhost in .env.example is a template, not a leaked password."""
    from code_reviewer.scanners.secrets import _false_positive
    item = {"type": "Basic Auth Credentials", "line_number": 1}
    assert _false_positive(tmp_path / ".env.example", item, "DATABASE_URL=postgres://app:change-me@localhost:5432/app")
    real = "DATABASE_URL=postgres://app:" + "Kq7-real-9xZ" + "@db:5432/app"   # built here so this file holds no credential
    assert not _false_positive(tmp_path / ".env", item, real)


def test_next_js_route_handlers_count_as_a_web_app(tmp_path):
    """PD-D1: an internet-facing Next.js app must be checked for security headers and rate limiting."""
    from code_reviewer.scanners.strengths import RELEVANCE
    code = "import { NextResponse } from 'next/server';\nexport async function POST(req: Request) {}\n"
    assert re.search(RELEVANCE["web"], code)


@pytest.mark.parametrize("expr, level", [
    ("LGPL-3.0-or-later", "weak"), ("Apache-2.0 AND LGPL-3.0-or-later", "weak"), ("MPL-2.0", "weak"),
    ("GPL-3.0-only", "strong"), ("AGPL-3.0", "strong"), ("GPL-2.0-only AND MIT", "strong"),
    ("MIT OR GPL-3.0", "none"), ("(MIT OR GPL-2.0) AND LGPL-2.1", "weak"),
    ("GPL-2.0 WITH Classpath-exception-2.0", "weak"), ("MIT", "none"),
])
def test_licence_level_follows_spdx_and_or(expr, level):
    """PD-F2: LGPL (sharp, used by every Next.js 15/16 app) is weak copyleft, not a 'publish your code' licence."""
    from code_reviewer.scanners.deps import licence_level
    assert licence_level(expr) == level


def test_ai_call_logging_is_recognised_from_the_reply_object():
    """PD-F3: logging reply.model and reply.usage is AI call logging."""
    from code_reviewer.scanners.strengths import PRACTICES
    pattern = next(p.pattern for p in PRACTICES if p.area == "AI call logging")
    assert re.search(pattern, "console.info('ai', { model: reply.model, usage: reply.usage })")


PAYDESK = Path(__file__).parent / "fixtures" / "paydesk"


def test_route_check_finds_the_middleware_gap_and_the_admin_route_without_a_role():
    """1.D.3: PayDesk bad #4 (middleware leaves /api out) and #25 (admin salaries: login but no role)."""
    from code_reviewer.scanners.routes import RoutesScanner
    r = RoutesScanner(["/api/admin", "/api/payslips"]).scan((PAYDESK / "bad").resolve())
    got = {(f.rule_id, f.severity.name) for f in r.findings if not f.rule_id.startswith("OWN-")}
    assert got == {("ROUTE-MIDDLEWARE-SKIPS-API", "HIGH"), ("ROUTE-NO-ROLE-CHECK", "BLOCKER")}
    assert {x["path"] for x in r.routes} >= {"/api/admin/salaries", "/api/employees/:id", "/auth/callback"}


def test_route_check_is_silent_on_properly_protected_apps():
    """The good versions protect every route (proxy matcher + public list; Express role helper in another file)."""
    from code_reviewer.scanners.routes import RoutesScanner
    assert RoutesScanner(["/api/admin", "/api/payslips"]).scan((PAYDESK / "good").resolve()).findings == []
    good_claims = Path(__file__).parent / "fixtures" / "claims_portal" / "good"
    assert RoutesScanner(["/admin", "/export"]).scan(good_claims.resolve()).findings == []


def test_route_without_any_login_check_is_reported(tmp_path):
    from code_reviewer.scanners.routes import RoutesScanner
    route = tmp_path / "app" / "api" / "admin" / "users"
    route.mkdir(parents=True)
    (route / "route.ts").write_text("export async function GET() { return Response.json(await db.users()); }\n")
    (tmp_path / "app" / "api" / "login").mkdir(parents=True)
    (tmp_path / "app" / "api" / "login" / "route.ts").write_text("export async function POST() {}\n")
    findings = RoutesScanner().scan(tmp_path).findings
    assert [(f.rule_id, f.severity.name) for f in findings] == [("ROUTE-NO-LOGIN", "BLOCKER")]


def test_fastapi_login_middleware_covers_every_route_except_its_open_paths(tmp_path):
    """Seen on this tool's own web app: an @app.middleware('http') that redirects to /login protects every route."""
    from code_reviewer.scanners.routes import RoutesScanner
    (tmp_path / "server.py").write_text(
        "def create_app():\n"
        "    @app.middleware('http')\n"
        "    async def guard(request, call_next):\n"
        "        if request.url.path not in ('/login', '/healthz') and not current(request):\n"
        "            return RedirectResponse('/login')\n"
        "        return await call_next(request)\n\n"
        "    @app.get('/projects')\n    def projects(request):\n        return []\n\n"
        "    @app.get('/healthz')\n    def health():\n        return 'ok'\n")
    r = RoutesScanner().scan(tmp_path)
    assert {x["path"]: x["login"] for x in r.routes} == {"/projects": "middleware", "/healthz": "public by name"}
    assert r.findings == []


EXPENSEDESK = Path(__file__).parent / "fixtures" / "expensedesk"


def test_django_routes_and_settings_are_checked():
    """Test pair 3 (ExpenseDesk) #3, #5-#9, #19, #25, #30: urls.py linked to the views' protection, and settings."""
    from code_reviewer.scanners.routes import RoutesScanner
    r = RoutesScanner(["/reports/export", "/receipts"]).scan((EXPENSEDESK / "bad").resolve())
    got = {(f.rule_id, f.severity.name, f.title.split(": ")[-1]) for f in r.findings if f.rule_id.startswith("ROUTE")}
    assert got == {("ROUTE-NO-LOGIN", "HIGH", "ANY /claims/"),
                   ("ROUTE-NO-ROLE-CHECK", "HIGH", "ANY /claims/:pk/approve/"),
                   ("ROUTE-NO-ROLE-CHECK", "BLOCKER", "ANY /reports/export/")}
    settings = {(f.rule_id, f.severity.name) for f in r.findings if f.rule_id.startswith("DJANGO")}
    assert settings == {("DJANGO-ALLOWED-HOSTS-ANY", "MED"), ("DJANGO-WEAK-PASSWORD-HASHER", "HIGH"),
                        ("DJANGO-SESSION-COOKIE-SECURE-OFF", "MED"), ("DJANGO-CSRF-COOKIE-SECURE-OFF", "MED"),
                        ("DJANGO-CORS-ALLOW-ALL", "MED"), ("DJANGO-DRF-OPEN-BY-DEFAULT", "BLOCKER"),
                        ("DJANGO-MEDIA-UNDER-STATIC", "HIGH")}


def test_django_login_required_middleware_protects_every_route_except_marked_ones():
    from code_reviewer.scanners.routes import RoutesScanner
    r = RoutesScanner(["/reports/export", "/receipts"]).scan((EXPENSEDESK / "good").resolve())
    assert r.findings == []
    login = {x["path"]: x["login"] for x in r.routes}
    assert login["/login/"] == "public (marked)" and login["/claims/"] == "middleware"


def test_drf_without_default_permission_is_high(tmp_path):
    from code_reviewer.scanners.routes import RoutesScanner
    (tmp_path / "settings.py").write_text('INSTALLED_APPS = ["django.contrib.auth", "rest_framework"]\n')
    got = [(f.rule_id, f.severity.name) for f in RoutesScanner().scan(tmp_path).findings]
    assert got == [("DJANGO-DRF-OPEN-BY-DEFAULT", "HIGH")]


def test_container_starting_a_development_server_is_reported(tmp_path):
    from code_reviewer.scanners.hygiene import HygieneScanner
    for cmd, bad in (('CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]', True),
                     ('CMD ["uvicorn", "app:app", "--reload"]', True), ('CMD ["npm", "run", "dev"]', True),
                     ('CMD ["gunicorn", "expensedesk.wsgi"]', False), ('CMD ["npm", "start"]', False)):
        (tmp_path / "Dockerfile").write_text(f"FROM python:3.14-slim\nUSER app\n{cmd}\n")
        ids = {f.rule_id for f in HygieneScanner().scan(tmp_path).findings}
        assert ("HYG-DOCKER-DEV-SERVER" in ids) == bad, cmd


def test_secret_scanner_never_sends_secrets_out_to_be_verified(monkeypatch, tmp_path):
    """ED-D13: detect-secrets posted a found Slack webhook to Slack to 'verify' it and dropped it when Slack said no.
    Found secrets must never leave the machine, and a rejected one is still a committed credential."""
    from code_reviewer.scanners import secrets
    calls = []

    class Done:
        returncode, stdout, stderr = 0, '{"results": {}}', ""
    monkeypatch.setattr(secrets, "run", lambda cmd, cwd, **k: calls.append(cmd) or Done())
    secrets.SecretsScanner()._detect_secrets(tmp_path)
    assert "--no-verify" in calls[0]


AGENTDESK = Path(__file__).parent / "fixtures" / "agentdesk"


def test_agent_tools_are_checked_for_what_they_let_the_model_do():
    """Test pair 4 (AgentDesk) #21-#28: SQL and code from the model, any URL, any file, refunds and closures
    without approval, sending to any address, tool results not marked as data."""
    from code_reviewer.scanners.agent_tools import AgentToolsScanner
    got = {(f.rule_id, f.severity.name, f.title.split("'")[1] if "'" in f.title else "")
           for f in AgentToolsScanner().scan((AGENTDESK / "bad").resolve()).findings
           if f.rule_id != "AGENT-SHARED-MEMORY"}
    assert got == {("AGENT-TOOL-RUNS-MODEL-INPUT", "BLOCKER", "run_sql"),
                   ("AGENT-TOOL-RUNS-MODEL-INPUT", "BLOCKER", "calculate"),
                   ("AGENT-TOOL-FETCHES-ANY-URL", "BLOCKER", "fetch_url"),
                   ("AGENT-TOOL-PATH-FROM-MODEL", "BLOCKER", "read_doc"),
                   ("AGENT-TOOL-NO-APPROVAL", "HIGH", "issue_refund"),
                   ("AGENT-TOOL-NO-APPROVAL", "HIGH", "close_account"),
                   ("AGENT-TOOL-OPEN-RECIPIENT", "HIGH", "send_email"),
                   ("AGENT-TOOL-RESULTS-UNTRUSTED", "HIGH", "")}


def test_carefully_built_agent_tools_raise_nothing():
    from code_reviewer.scanners.agent_tools import AgentToolsScanner
    r = AgentToolsScanner().scan((AGENTDESK / "good").resolve())
    assert r.findings == [] and "5 AI agent tool(s) checked" in r.detail


def test_routes_see_role_dependencies_and_unsigned_webhooks():
    from code_reviewer.scanners.routes import RoutesScanner
    good = RoutesScanner(["/admin", "/refunds"]).scan((AGENTDESK / "good").resolve())
    assert good.findings == []
    bad = RoutesScanner(["/admin", "/refunds"]).scan((AGENTDESK / "bad").resolve())
    assert ("ROUTE-WEBHOOK-NO-SIGNATURE", "HIGH") in {(f.rule_id, f.severity.name) for f in bad.findings}


def test_ai_tracing_and_named_email_services_are_inventoried(tmp_path):
    from code_reviewer.scanners.dataflows import DataFlowScanner
    (tmp_path / "app.py").write_text('import os\nos.environ["LANGCHAIN_TRACING_V2"] = "true"\n'
                                     'URL = "https://api.postmarkapp.com/email"\n')
    names = {d["service"] for d in DataFlowScanner().scan(tmp_path).inventory}
    assert names == {"LangSmith (AI tracing)", "Postmark (email)"}


def test_staff_only_routes_from_the_profile_need_a_role_check():
    """Claims Portal #25: the imports are staff-only, which their names cannot show; the owner lists them."""
    from code_reviewer.scanners.routes import RoutesScanner
    staff = ["/claims/import", "/claims/import-yaml"]
    bad = Path(__file__).parent / "fixtures" / "claims_portal" / "bad"
    got = {(f.rule_id, f.severity.name, f.title.split(": ")[-1])
           for f in RoutesScanner(["/admin", "/export"], staff).scan(bad.resolve()).findings}
    assert {("ROUTE-NO-ROLE-CHECK", "BLOCKER", "POST /claims/import"),
            ("ROUTE-NO-ROLE-CHECK", "BLOCKER", "POST /claims/import-yaml")} <= got
    good = Path(__file__).parent / "fixtures" / "claims_portal" / "good"
    assert RoutesScanner(["/admin", "/export"], staff).scan(good.resolve()).findings == []


def test_profile_keeps_staff_only_routes(tmp_path):
    from code_reviewer import profile
    text = profile.render({"name": "x", "staff_routes": "/claims/import, /reports"})
    (tmp_path / ".code-reviewer.yml").write_text(text)
    assert profile.load(tmp_path).staff_only_routes == ["/claims/import", "/reports"]


def test_false_alarms_can_cover_blockers_but_known_issues_cannot():
    from code_reviewer import baseline
    from code_reviewer.models import Finding
    f = Finding("SECRET-jwt", Severity.BLOCKER, "Committed secret", "tests/x.py", 1, "gitleaks", evidence="e")
    known = {f.fingerprint: {"rule_id": "SECRET-jwt", "reason": "later", "owner": "o", "expires": "2099-01-01"}}
    assert baseline.split([f], known)[0] == [f]                       # still open
    alarm = {f.fingerprint: {**known[f.fingerprint], "kind": "false-alarm", "reason": "jwt.io example token"}}
    open_, ok = baseline.split([f], alarm)
    assert open_ == [] and ok[0][1]["kind"] == "false-alarm"


LOANDESK = Path(__file__).parent / "fixtures" / "loandesk"


def test_go_routes_are_linked_to_their_middleware_and_login_checks():
    """Test pair 5 (LoanDesk, Go) #15, #17, #21, #31, #32."""
    from code_reviewer.scanners.routes import RoutesScanner
    bad = RoutesScanner(["/admin", "/reports/export"]).scan((LOANDESK / "bad").resolve())
    got = {(f.rule_id, f.severity.name, f.title.split(": ")[-1]) for f in bad.findings}
    assert {("ROUTE-NO-LOGIN", "HIGH", "ANY /loans"), ("ROUTE-NO-LOGIN", "HIGH", "ANY /loans/get"),
            ("ROUTE-NO-LOGIN", "HIGH", "ANY /profile"),
            ("ROUTE-NO-ROLE-CHECK", "BLOCKER", "ANY /reports/export"),
            ("ROUTE-NO-ROLE-CHECK", "BLOCKER", "ANY /admin/loans/approve")} <= got
    good = RoutesScanner(["/admin", "/reports/export"]).scan((LOANDESK / "good").resolve())
    assert good.findings == [] and {x["login"] for x in good.routes} == {"middleware", "public by name"}


def test_unrated_vulnerabilities_count_as_high():
    """LoanDesk web run: Trivy rates some Go advisories UNKNOWN, which crashed the whole dependency check."""
    assert Severity.parse("UNKNOWN") == Severity.HIGH


def test_trivy_result_with_an_unrated_vulnerability_is_reported_not_crashed(monkeypatch, tmp_path):
    from code_reviewer.scanners import deps
    out = {"Results": [{"Target": "go.mod", "Vulnerabilities": [
        {"PkgName": "golang.org/x/net", "InstalledVersion": "v0.0.0-2020", "VulnerabilityID": "GO-2024-1",
         "Severity": "UNKNOWN", "Title": "an unrated advisory", "FixedVersion": "0.33.0"}]}]}

    class Done:
        returncode, stdout, stderr = 0, json.dumps(out), ""
    monkeypatch.setattr(deps, "run", lambda cmd, cwd, **k: Done())
    monkeypatch.setattr(deps, "tool_cmd", lambda name: ["trivy"])
    (tmp_path / "go.mod").write_text("module x\n")
    r = deps.TrivyScanner().scan(tmp_path)
    assert [(f.rule_id, f.severity.name) for f in r.findings] == [("DEP-golang.org/x/net@v0.0.0-2020", "HIGH")]



OWNERSHIP_CASES = {"claims_portal": (["/admin", "/export"], ["/claims/import", "/claims/import-yaml"]),
                   "paydesk": (["/api/admin", "/api/payslips"], []), "expensedesk": (["/reports/export", "/receipts"], []),
                   "agentdesk": (["/admin", "/refunds"], []), "loandesk": (["/admin", "/reports/export"], [])}


def test_records_are_tied_to_the_logged_in_user():
    """The 'business logic' gaps of all five test pairs: IDOR by ID, lists of everyone's records, records loaded into
    the AI by a caller-chosen ID, self-approval, bulk delete, identity taken from the request body."""
    from code_reviewer.scanners.routes import RoutesScanner
    expected = {
        "claims_portal": {("NO-OWNER-CHECK", "GET /claims/search"), ("NO-OWNER-CHECK", "GET /claims/{claim_id}"),
                          ("NO-OWNER-CHECK", "POST /assistant/ask")},
        "paydesk": {("NO-OWNER-CHECK", "GET /api/employees/:id"), ("NO-OWNER-CHECK", "POST /api/assistant"),
                    ("IDENTITY-FROM-REQUEST", "POST /api/assistant")},
        "expensedesk": {("NO-OWNER-CHECK", "ANY /claims/:pk/"), ("SELF-APPROVAL", "ANY /claims/:pk/approve/"),
                        ("NO-OWNER-CHECK", "ANY /claims/bulk-delete/")},
        "agentdesk": {("IDENTITY-FROM-REQUEST", "POST /chat")},
        "loandesk": {("NO-OWNER-CHECK", "ANY /loans/get"), ("SELF-APPROVAL", "ANY /admin/loans/approve")},
    }
    for name, (sensitive, staff) in OWNERSHIP_CASES.items():
        fixtures = Path(__file__).parent / "fixtures" / name
        bad = RoutesScanner(sensitive, staff).scan((fixtures / "bad").resolve())
        got = {(f.rule_id[4:], f.title.split(": ")[-1]) for f in bad.findings if f.rule_id.startswith("OWN-")}
        assert expected[name] <= got, (name, expected[name] - got)
        good = RoutesScanner(sensitive, staff).scan((fixtures / "good").resolve())
        assert not [f for f in good.findings if f.rule_id.startswith("OWN-")], name


def test_one_shared_conversation_memory_is_reported_but_per_user_memory_is_not(tmp_path):
    from code_reviewer.scanners.agent_tools import _shared_memory
    (tmp_path / "shared.py").write_text('HISTORY = []\ndef r(m):\n    HISTORY.append({"role": "user", "content": m})\n')
    (tmp_path / "per_user.py").write_text('HISTORY = {}\ndef r(u, m):\n'
                                          '    HISTORY.setdefault(u, []).append({"role": "user", "content": m})\n')
    texts = {p: p.read_text() for p in tmp_path.iterdir()}
    assert [f.file for f in _shared_memory(tmp_path, texts)] == ["shared.py"]


def test_upgrade_advice_never_names_a_version_that_does_not_exist():
    """0.9.18 web run: node-serialize has no fixed version; the report said 'Upgrade node-serialize to <0.0.0'."""
    from code_reviewer.scanners.deps import _fix_advice
    text = _fix_advice("node-serialize", "0.0.4", ["<0.0.0", ""])
    assert "<0.0.0" not in text and "No fixed version of node-serialize" in text
    # Some fixed, some not: never "clears all"
    mixed = _fix_advice("lib", "1.0.0", ["1.2.0", ""])
    assert "1.2.0" in mixed and "clears all" not in mixed and "1 of the 2" in mixed
    assert "clears all" in _fix_advice("lib", "1.0.0", [">= 1.2.0", "1.1.0"])


def test_npm_audit_advice_uses_npms_own_fix_information():
    from code_reviewer.scanners.deps import _npm_fix
    assert _npm_fix("tinypool", {"name": "vitest", "version": "4.0.5", "isSemVerMajor": True}) == (
        "Upgrade vitest to 4.0.5 (it brings in a fixed tinypool); this is a major version, so check its release notes "
        "for breaking changes.")
    assert "npm audit fix" in _npm_fix("x", True)
    assert "No fixed version of x" in _npm_fix("x", False)


def test_redaction_keeps_go_module_versions_and_only_hides_real_card_numbers():
    from code_reviewer.ai.redact import redact
    text, counts = redact("golang.org/x/crypto v0.0.0-20200622213623-75b288015ac9: 26 known vulnerabilities")
    assert "v0.0.0-20200622213623-75b288015ac9" in text and not counts
    text, counts = redact("card 4111 1111 1111 1111 and 4242-4242-4242-4242. order 1234567890123")
    assert text == "card [REDACTED:CARD] and [REDACTED:CARD]. order 1234567890123" and counts == {"CARD": 2}


def test_upgrade_advice_explains_a_go_development_snapshot_and_a_module_with_no_fix():
    from code_reviewer.scanners.deps import _fix_advice
    assert _fix_advice("github.com/dgrijalva/jwt-go", "v3.2.0+incompatible", [""]).startswith(
        "No fixed version of github.com/dgrijalva/jwt-go exists")
    advice = _fix_advice("golang.org/x/crypto", "v0.45.0", ["0.58.1-0.20261009181718-2f1f834330b2", "0.50.0"])
    assert "development snapshot" in advice and "tagged release" in advice
    assert "snapshot" not in _fix_advice("jinja2", "2.11.2", ["3.1.6"])


def _fake_trivy_db(folder, days_old):
    import json as _json
    from datetime import datetime, timedelta, timezone
    (folder / "db").mkdir(parents=True)
    (folder / "db" / "trivy.db").write_text("db")
    when = (datetime.now(timezone.utc) - timedelta(days=days_old)).isoformat().replace("+00:00", "Z")
    (folder / "db" / "metadata.json").write_text(_json.dumps({"Version": 2, "UpdatedAt": when}))


def _trivy_with_failing_update(monkeypatch, tmp_path, days_old):
    import subprocess
    from code_reviewer.scanners import deps
    shipped, own = tmp_path / "shipped", tmp_path / "own"
    _fake_trivy_db(shipped, days_old)
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(shipped))
    monkeypatch.setenv("CODE_REVIEWER_TRIVY_CACHE", str(own))
    real_access = deps.os.access
    monkeypatch.setattr(deps.os, "access", lambda p, m: False if Path(p) == shipped else real_access(p, m))
    monkeypatch.setattr(deps, "tool_cmd", lambda name: [name])
    calls = []

    def fake_run(cmd, cwd, timeout=900):
        calls.append(cmd)
        if "--skip-db-update" in cmd:
            return subprocess.CompletedProcess(cmd, 0, '{"Results": []}', "")
        return subprocess.CompletedProcess(cmd, 1, "", "FATAL init error: failed to download vulnerability DB: "
                                                        "open /opt/trivy-cache/db/trivy.db: permission denied")
    monkeypatch.setattr(deps, "run", fake_run)
    return deps.TrivyScanner(), own, calls


def test_trivy_uses_a_writable_copy_and_says_how_old_the_database_is_when_it_cannot_update(monkeypatch, tmp_path):
    scanner, own, calls = _trivy_with_failing_update(monkeypatch, tmp_path, days_old=2)
    result = scanner.scan(tmp_path)
    assert result.status == Status.RAN and "2 day(s) old" in result.detail
    assert (own / "db" / "trivy.db").exists() and str(own) in calls[0]


def test_trivy_refuses_to_vouch_when_its_database_is_too_old_to_trust(monkeypatch, tmp_path):
    scanner, _, _ = _trivy_with_failing_update(monkeypatch, tmp_path, days_old=30)
    with pytest.raises(RuntimeError, match="30 days old"):
        scanner.scan(tmp_path)


def test_reports_name_the_uploaded_zip_with_its_fingerprint(tmp_path):
    import hashlib
    import zipfile
    from code_reviewer.app.intake import zip_fingerprint
    z = tmp_path / "app.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("main.py", "print('hi')\n")
    assert zip_fingerprint(z) == hashlib.sha256(z.read_bytes()).hexdigest()[:16].upper()


def test_bandit_findings_explain_and_fix_and_md5_advice_is_not_usedforsecurity():
    """0.9.20 web run: Bandit findings said only 'CWE-327' and gave no fix; B324's title suggests
    usedforsecurity=False, which hides an MD5 password hash instead of fixing it."""
    from code_reviewer.scanners.static import BANDIT_ADVICE
    why, fix = BANDIT_ADVICE["B324"]
    assert "only silences" in why and "bcrypt" in fix
    for tid in ("B105", "B108", "B403", "B404", "B110"):
        assert all(BANDIT_ADVICE[tid]), tid


def test_secret_evidence_names_the_setting_and_never_shows_the_value():
    """0.9.20 web run: a gitleaks finding showed only 'REDACTED'. The setting name is now shown, the value never;
    a name that could itself be part of a credential is masked too."""
    from code_reviewer.scanners.secrets import _mask
    from code_reviewer.ai.redact import redact
    # Credential-shaped values are built here, so this file holds nothing a secret scanner (ours included) reports.
    aws, gh = "AKIA" + "Z" * 16, "ghp" + "_" + "abcdefghijklmnopqrstuvwxyz0123456789"
    shown = _mask(f'AWS_ACCESS_KEY_ID = "{aws}"')
    assert shown == 'AWS_ACCESS_KEY_ID = [REDACTED:SECRET] (22 characters)'
    assert redact(shown)[0] == shown          # the report's own redaction pass leaves it readable
    assert _mask("export SMTP_PASSWORD=hunter2hunter2") == "export SMTP_PASSWORD=[REDACTED:SECRET] (14 characters)"
    assert "AKIA" not in _mask(f"{aws}:secretvalue123")
    assert "ghp_" not in _mask(f"{gh}: x")
    assert "zzzz" not in _mask('client = make(token="zzzzzzzzzzzzzzzzzzzz")')


def test_no_empty_list_notice_when_the_profile_says_no_ai(tmp_path):
    """0.9.20 LoanDesk report: 'ai.approved_providers is empty, so that check is off' although the profile says the
    project uses no AI, where the stricter 'no AI provider at all' check applies."""
    from code_reviewer import profile
    (tmp_path / ".code-reviewer.yml").write_text("ai:\n  uses_ai: false\n  approved_providers: []\n  approved_models: []\n")
    assert not [p for p in profile.load(tmp_path).problems if "is empty" in p]
    (tmp_path / ".code-reviewer.yml").write_text("ai:\n  uses_ai: true\n  approved_providers: []\n")
    assert [p for p in profile.load(tmp_path).problems if "approved_providers is empty" in p]


def test_standards_counts_add_up_when_an_item_is_not_applicable(tmp_path):
    """0.9.20 LoanDesk report: ISO 42001 listed '0 with issues, 0 gaps, 3 clear, 18 evidence, 43 notifications' (64 of
    65); the summary said 4 were checked and clear. A.6.2.8 (AI logging) is not applicable without AI."""
    from code_reviewer import profile, report, standards, summary
    from code_reviewer.models import Review
    review = Review(target="x", commit="", started="2026-12-07T00:00:00+00:00", results=[])
    rows = [c for c in standards.coverage(review) if c["standard"] == "ISO42001"]
    na = sum(1 for c in rows if c["status"] == "not-applicable")
    assert na >= 1
    tech = report.markdown(review, Severity.MED, None, [])
    line = next(ln for ln in tech.splitlines() if ln.startswith(f"{len(rows)} items:"))
    assert sum(int(n) for n in __import__("re").findall(r"(\d+) (?:with|gaps|checked|not app|supported|notif)", line)) \
        == len(rows), line
    plain = summary.write(review, True, [], profile.load(tmp_path), Severity.MED)
    assert f"{na} not applicable to this project" in plain


def test_every_test_pair_has_a_complete_machine_checkable_answer_key():
    """scripts/score_pair.py scores a review of each bad version against these; every planted flaw must be in them."""
    import re
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
    from score_pair import RANK, score
    for name in ("claims_portal", "paydesk", "expensedesk", "agentdesk", "loandesk"):
        exp = json.loads((Path(__file__).parent / "fixtures" / name / "expected-bad.json").read_text())
        assert [f["n"] for f in exp["flaws"]] == list(range(1, 41)), name
        for flaw in exp["flaws"]:
            assert flaw["need"], (name, flaw["n"])
            for need in flaw["need"]:
                re.compile(need["rule"])
                assert need["min"] in RANK, (name, flaw["n"])
        caught, problems = score(exp, {"findings": []})
        assert caught == [] and len(problems) == 40       # an empty review catches nothing


def test_bank_account_numbers_are_masked_by_the_name_they_are_stored_under():
    """Reports quote code; a bank account number in seed data must not be copied into them. The name decides,
    because a bare 10-digit number could be an order number or a timestamp."""
    from code_reviewer.ai.redact import redact
    seed = '{"name": "Thandi Mokoena", "bank_account": "1234509876", "salary": 45000}'
    out, counts = redact(seed)
    assert "1234509876" not in out and '"bank_account": "[REDACTED:BANK_ACCOUNT]"' in out and counts["BANK_ACCOUNT"] == 1
    assert "45000" in out
    for kept in ("account_id = 12345678", "accounts = 1234567", "account_count: 123456", 'bankAccountType = "cheque"',
                 "bank_account_verified = 1", "order_number = 1234509876"):
        assert redact(kept)[0] == kept, kept


def _fake_tool(monkeypatch, module, stdout):
    class Done:
        returncode, stderr = 0, ""
    Done.stdout = json.dumps(stdout)
    monkeypatch.setattr(module, "run", lambda cmd, cwd, **k: Done())
    monkeypatch.setattr(module, "tool_cmd", lambda name: [name])


def test_trivy_library_and_setting_findings_say_what_they_mean(monkeypatch, tmp_path):
    """Every finding explains the risk: a vulnerable library and a Dockerfile setting too, not only a fix."""
    from code_reviewer.scanners import deps
    _fake_tool(monkeypatch, deps, {"Results": [
        {"Target": "requirements.txt", "Vulnerabilities": [
            {"PkgName": "PyYAML", "InstalledVersion": "5.3", "VulnerabilityID": "CVE-2020-1747", "Severity": "CRITICAL",
             "Title": "arbitrary command execution", "FixedVersion": "5.3.1",
             "Description": "A vulnerability was discovered in the PyYAML library\nwhen processing untrusted YAML."},
            {"PkgName": "PyYAML", "InstalledVersion": "5.3", "VulnerabilityID": "CVE-2020-14343", "Severity": "HIGH",
             "Title": "incomplete fix", "FixedVersion": "5.4"}]},
        {"Target": "Dockerfile", "Misconfigurations": [
            {"ID": "DS-0002", "Status": "FAIL", "Severity": "HIGH", "Title": "Image user should not be 'root'",
             "Message": "Specify at least 1 USER command", "Resolution": "Add 'USER <non root user name>' line",
             "Description": "Running containers with 'root' user can lead to a container escape situation."}]}]})
    (tmp_path / "requirements.txt").write_text("PyYAML==5.3\n")
    found = {f.rule_id: f for f in deps.TrivyScanner().scan(tmp_path).findings}
    lib = found["DEP-PyYAML@5.3"]
    assert lib.why.startswith("This version has publicly listed vulnerabilities.")
    assert "(CVE-2020-1747): A vulnerability was discovered in the PyYAML library when processing" in lib.why
    assert found["TRIVY-DS-0002"].why == "Running containers with 'root' user can lead to a container escape situation."


def test_npm_audit_title_names_the_installed_version_and_explains_transitive_findings(monkeypatch, tmp_path):
    from code_reviewer.scanners import deps
    _fake_tool(monkeypatch, deps, {"vulnerabilities": {
        "tinypool": {"severity": "critical", "range": "<=2.1.1", "nodes": ["node_modules/tinypool"],
                     "via": [{"title": "Prototype Pollution gadget", "severity": "critical"}], "fixAvailable": True},
        "vite-node": {"severity": "moderate", "range": "<=2.2.0-beta.2", "nodes": ["node_modules/vite-node"],
                      "via": ["vite"], "fixAvailable": True}}})
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "x"}, "node_modules/tinypool": {"version": "0.8.4"}, "node_modules/vite-node": {"version": "1.6.0"}}}))
    found = {f.rule_id: f for f in deps.NpmAuditScanner().scan(tmp_path).findings}
    assert found["NPM-tinypool"].title == "tinypool 0.8.4: known vulnerabilities (affected versions <=2.1.1)"
    assert found["NPM-tinypool"].why.startswith("This version has publicly listed vulnerabilities.")
    assert "own code has no listed advisory" not in found["NPM-tinypool"].why
    assert "vite-node's own code has no listed advisory: it is flagged because it depends on vite, which does." \
        in found["NPM-vite-node"].why


def test_good_versions_get_only_true_improvement_suggestions(tmp_path):
    """'Worth improving' must never tell the owner to add what the code already does, in any language: Go's
    os.Getenv and go.sum, db.QueryRowContext(ctx, "... $1"), Django forms, Depends(auth.current_user), a
    'login failed' log line, and React's own escaping all count. What is left must be really missing."""
    import shutil
    from code_reviewer.scanners.strengths import StrengthsScanner
    expected = {"claims_portal": set(), "paydesk": set(), "expensedesk": set(),
                "agentdesk": {"Input validation"},      # request.json() is used without a schema
                "loandesk": {"Environments"}}           # no APP_ENV or similar setting
    for name, want in expected.items():
        # Outside tests/fixtures, as an uploaded zip is (the scanner skips fixture folders inside a project).
        dest = tmp_path / name
        shutil.copytree(Path(__file__).parent / "fixtures" / name / "good", dest)
        r = StrengthsScanner().scan(dest)
        assert {i["area"] for i in r.improvements} == want, name
    react = {s["area"]: s["detail"] for s in StrengthsScanner().scan(tmp_path / "paydesk").strengths}
    assert react["Output escaping"].startswith("Text is rendered through React")
    shutil.copytree(Path(__file__).parent / "fixtures" / "paydesk" / "bad", tmp_path / "paydesk-bad")
    assert "Output escaping" in {i["area"] for i in StrengthsScanner().scan(tmp_path / "paydesk-bad").improvements}


def test_platform_builds_of_one_library_are_one_licence_finding(monkeypatch, tmp_path):
    """sharp ships its LGPL libvips once per operating system; that is one licence decision, not fourteen."""
    from code_reviewer.scanners import deps
    lics = [{"PkgName": f"@img/sharp-libvips-{p}", "Name": "LGPL-3.0-or-later", "Severity": "HIGH"}
            for p in ("darwin-arm64", "linux-x64", "linuxmusl-arm64")]
    lics += [{"PkgName": "@img/sharp-win32-x64", "Name": "Apache-2.0 AND LGPL-3.0-or-later", "Severity": "HIGH"},
             {"PkgName": "some-linux-tool", "Name": "LGPL-2.1-only", "Severity": "HIGH"},
             {"PkgName": "gpl-thing", "Name": "GPL-3.0-only", "Severity": "HIGH"}]
    _fake_tool(monkeypatch, deps, {"Results": [{"Target": "package-lock.json", "Licenses": lics}]})
    (tmp_path / "package-lock.json").write_text("{}")
    titles = sorted(f.title for f in deps.TrivyScanner().scan(tmp_path).findings)
    assert titles == [
        "@img/sharp-libvips (3 platform builds) uses a weak copyleft licence (LGPL-3.0-or-later)",
        "@img/sharp-win32-x64 uses a weak copyleft licence (Apache-2.0 AND LGPL-3.0-or-later)",
        "gpl-thing uses a restrictive licence (GPL-3.0-only)",
        "some-linux-tool uses a weak copyleft licence (LGPL-2.1-only)"]


# --- 0.9.22: a .git folder that comes with the code can't make git run a program ----------------------------------

def _git_repo(path, *extra_config):
    path.mkdir(parents=True)
    git = lambda *a: subprocess.run(["git", "-C", str(path), *a], check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (path / "a.txt").write_text("one\n")
    git("add", "-A")
    git("commit", "-qm", "one")
    (path / "a.txt").write_text("two\n")
    (path / ".gitattributes").write_text("* diff=evil\n")
    git("add", "-A")
    git("commit", "-qm", "two")
    for key, value in extra_config:
        git("config", key, value)
    return path


def test_git_settings_from_the_reviewed_code_are_overridden(tmp_path, monkeypatch):
    from code_reviewer.scanners import base, secrets as sec
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    env = base.safe_git_env(tmp_path)
    keys = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))}
    assert keys["core.fsmonitor"] == "false" and keys["log.showSignature"] == "false"
    assert keys["safe.directory"] == tmp_path.resolve().as_posix() and "GIT_DIR" not in env
    assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_NO_REPLACE_OBJECTS"] == "1"
    calls = []

    def fake_run(cmd, cwd, timeout=900, env=None):
        calls.append((cmd, env))
        Path(cmd[cmd.index("--report-path") + 1]).write_text("[]")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(sec, "run", fake_run)
    monkeypatch.setattr(sec, "tool_cmd", lambda name: [name])
    (tmp_path / ".git").mkdir()
    sec.SecretsScanner()._gitleaks(tmp_path)
    git_cmd, git_env = calls[0]
    opts = git_cmd[git_cmd.index("--log-opts") + 1]
    assert {"--no-textconv", "--no-ext-diff", "--no-show-signature", "--all"} <= set(opts.split())
    assert git_env["GIT_CONFIG_NOSYSTEM"] == "1" and all(e is not None for _, e in calls)


def test_history_that_points_at_another_folder_is_not_read(tmp_path):
    from code_reviewer.scanners.base import git_history_here
    assert git_history_here(tmp_path) == "no .git folder"
    (tmp_path / ".git").write_text("gitdir: /somewhere/else/.git\n")
    assert "link to another folder" in git_history_here(tmp_path)
    (tmp_path / ".git").unlink()
    (tmp_path / ".git" / "objects" / "info").mkdir(parents=True)
    assert git_history_here(tmp_path) == ""
    (tmp_path / ".git" / "objects" / "info" / "alternates").write_text("/somewhere/else/objects\n")
    assert "alternates" in git_history_here(tmp_path)


@pytest.mark.skipif(not shutil.which("git") or not shutil.which("gitleaks"), reason="needs git and gitleaks")
def test_uploaded_git_folder_cannot_run_a_command(tmp_path):
    """Before 0.9.22, a zip holding a .git folder with a 'textconv' diff filter made the server run that command
    when the secrets scan read the history."""
    from code_reviewer.engine import _commit
    from code_reviewer.scanners.secrets import SecretsScanner
    marker = tmp_path / "RAN"
    repo = _git_repo(tmp_path / "upload", ("diff.evil.textconv", f"sh -c 'touch {marker}; cat \"$1\"' -"),
                     ("core.fsmonitor", f"sh -c 'touch {marker}'"), ("log.showSignature", "true"),
                     ("gpg.program", f"sh -c 'touch {marker}'"))
    result = SecretsScanner().scan(repo)
    assert result.status == Status.RAN and "full git history" in result.detail
    assert len(_commit(repo)) >= 7
    assert not marker.exists()
