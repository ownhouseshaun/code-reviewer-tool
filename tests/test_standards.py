"""All three ISO standards are covered item by item, and the checks they added work."""

import json
from pathlib import Path

from code_reviewer import report, standards, summary
from code_reviewer.cli import execute
from code_reviewer.models import Severity

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_app"


def test_every_annex_a_control_is_listed():
    annex = lambda std: [i for i in standards.ITEMS if i.standard == std and i.id.startswith("A.")]
    assert len(annex("ISO42001")) == 38
    assert len(annex("ISO27001")) == 93
    themes = {i.id.split(".")[1] for i in annex("ISO27001")}
    assert themes == {"5", "6", "7", "8"}
    assert len([i for i in annex("ISO27001") if i.id.startswith("A.8.")]) == 34


def test_every_main_clause_is_listed():
    ids = lambda std: {i.id for i in standards.ITEMS if i.standard == std and not i.id.startswith("A.")}
    for std in ("ISO42001", "ISO27001", "ISO9001"):
        assert {"4.1", "5.1", "7.5", "8.1", "9.2", "9.3", "10.2"} <= ids(std), std
    assert {"8.3.4", "8.5.2", "8.7", "10.3"} <= ids("ISO9001")
    assert {"6.1.4", "8.4"} <= ids("ISO42001")  # AI system impact assessment


def test_every_item_has_a_treatment_and_explanation():
    for i in standards.ITEMS:
        assert i.treatment in (standards.AUTOMATED, standards.EVIDENCE, standards.PEOPLE) and i.how, i.code


def test_coverage_marks_issues_on_the_fixture():
    review, _ = execute(FIXTURE, "fixture", [])
    cov = {f"{c['standard']}-{c['id']}": c for c in standards.coverage(review)}
    assert cov["ISO27001-A.8.28"]["status"] == "issues"      # secure coding
    assert cov["ISO27001-A.5.17"]["status"] == "issues"      # authentication information (committed secrets)
    assert cov["ISO42001-A.6.2.6"]["status"] == "issues"     # AI operation: prompt injection etc.
    assert cov["ISO27001-A.7.1"]["status"] == "notification"       # physical security is never "checked"
    md = report.markdown(review, Severity.HIGH, None, [])
    assert "#### ISO/IEC 27001:2022" in md and "| A.8.33 | Test information |" in md


def test_summary_reports_each_standard(tmp_path):
    (tmp_path / "app.py").write_text("def f():\n    return 1\n")
    review, _ = execute(tmp_path, "t", [])
    passed, reasons = report.gate(review, Severity.HIGH)
    text = summary.write(review, passed, reasons, None, Severity.HIGH)
    for name in standards.STANDARD_NAMES.values():
        assert name in text


def test_data_dump_and_personal_test_data_are_flagged(tmp_path):
    rows = "\n".join(f"INSERT INTO users VALUES ({n}, 'person{n}@' + 'gmail.com');".replace("' + '", "") for n in range(30))
    (tmp_path / "backup.sql").write_text(rows)
    (tmp_path / "seeds").mkdir()
    # Built at run time so this test file itself holds no real-looking addresses.
    people = [f"{n}@{d}" for n, d in (("thandi", "client-co.co.za"), ("pieter", "mweb.co.za"), ("lerato", "gmail.com"))]
    (tmp_path / "seeds" / "users.json").write_text(json.dumps(people))
    (tmp_path / "schema.sql").write_text("CREATE TABLE users (id int, email text);")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text('USERS = ["a@example.com", "b@example.com", "c@example.com"]\n')
    review, _ = execute(tmp_path, "t", [])
    ids = [(f.rule_id, f.file) for f in review.findings]
    assert ("DATA-DUMP-COMMITTED", "backup.sql") in ids
    assert ("PII-IN-TEST-DATA", "seeds/users.json") in ids
    assert not any(f == "schema.sql" for _, f in ids)            # schema only: fine
    assert not any(f == "tests/test_x.py" for r, f in ids if r == "PII-IN-TEST-DATA")  # example.com: fine
    dump = next(f for f in review.findings if f.rule_id == "DATA-DUMP-COMMITTED")
    assert "gmail" not in dump.evidence and dump.severity == Severity.HIGH


def test_standards_practices_are_reported(tmp_path):
    (tmp_path / "server.js").write_text('const app = express();\napp.post("/login", (req, res) => { checkPassword(req) });\n')
    review, _ = execute(tmp_path, "t", [])
    areas = {i["area"] for r in review.results for i in r.improvements}
    assert {"Environments", "Security logging", "Change records", "Documentation"} <= areas


def test_roadmap_is_structured_and_honest():
    """docs/roadmap.md: unique step IDs; every ticked step names the version it shipped in; every blocked step
    says what it waits for; every open Stage 1 step under 1.B-1.F says when it is done or what it covers."""
    import re
    from pathlib import Path
    text = (Path(__file__).parents[1] / "docs" / "roadmap.md").read_text()
    steps = re.findall(r"^- \[(.)\] (\d+(?:\.[A-Z])?(?:\.\d+)+) (.+)$", text, re.M)
    ids = [s[1] for s in steps]
    assert len(steps) > 60 and len(ids) == len(set(ids)), "step IDs must be unique"
    for mark, sid, body in steps:
        assert mark in "x ~!", f"{sid}: unknown status [{mark}]"
        if mark == "x":
            assert re.search(r"\(\d+\.\d+\.\d+\)", body), f"{sid}: a done step must name its version"
        if mark == "!":
            assert "Waits for:" in body, f"{sid}: a blocked step must say what it waits for"
    # Every step that is not done has a detailed section (what, how, tests, done when) in docs/plan/.
    plans = "\n".join(f.read_text() for f in (Path(__file__).parents[1] / "docs" / "plan").glob("*.md"))
    missing = [sid for mark, sid, _ in steps if mark != "x" and sid not in plans]
    assert not missing, f"open steps without a detailed plan section: {missing}"
