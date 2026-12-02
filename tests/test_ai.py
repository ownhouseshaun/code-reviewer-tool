"""The AI layer: redaction, advisory-only verdicts, and graceful failure. Claude is simulated here; the live
measurement is scripts/eval_ai.py."""

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from code_reviewer import report
from code_reviewer.ai.redact import redact
from code_reviewer.ai.review import AIReviewer, build_requests
from code_reviewer.cli import execute
from code_reviewer.models import Severity, Status

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_app"


class FakeMessages:
    def __init__(self, reply, stop_reason="end_turn", exc=None):
        self.reply, self.stop_reason, self.exc, self.calls = reply, stop_reason, exc, []

    def create(self, **params):
        self.calls.append(params)
        if self.exc:
            raise self.exc
        reply = self.reply(params) if callable(self.reply) else self.reply
        return SimpleNamespace(stop_reason=self.stop_reason,
                               content=[SimpleNamespace(type="text", text=json.dumps(reply))])


class FakeClient:
    def __init__(self, **kw):
        self.messages = FakeMessages(**kw)
        self.beta = SimpleNamespace(messages=self.messages)


@pytest.fixture(scope="module")
def fixture_review():
    review, _ = execute(FIXTURE, "fixture", [])
    return review


# --- redaction -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text,label", json.loads((Path(__file__).parent / "fixtures" / "redaction_samples.json").read_text()))
def test_redaction_removes_sensitive_values(text, label):
    out, counts = redact(text)
    assert f"[REDACTED:{label}]" in out and counts.get(label)


def test_redaction_keeps_ordinary_code():
    code = "def add(a, b):\n    return a + b  # simple sum of 2 values\nPORT = 8443\n"
    assert redact(code)[0] == code


def test_nothing_sensitive_from_the_fixture_reaches_the_payload(fixture_review):
    payload = AIReviewer(client=FakeClient(reply={})).payload(FIXTURE, fixture_review.findings)
    fixture_text = "\n".join(p.read_text(errors="replace") for p in FIXTURE.iterdir() if p.is_file())
    # The planted values are read from the fixture, so no fake secret is written in this file.
    secrets = re.findall(r"(?<!\d)\d{13}(?!\d)", fixture_text)                       # ID number
    secrets += re.findall(r"\bAKIA[A-Z0-9]{16}\b", fixture_text)                      # AWS key
    secrets += re.findall(r'DB_PASSWORD = "([^"]+)"', fixture_text)                    # password
    secrets += re.findall(r"^SECRET_KEY=(\S+)", (FIXTURE / ".env").read_text(), re.M)  # .env value
    assert len(secrets) >= 4
    for secret in secrets:
        assert secret not in payload


# --- review behaviour ------------------------------------------------------------------------------------

def _answer_everything(verdict="confirmed", extra=None):
    def reply(params):
        msg = params["messages"][0]["content"]
        items = json.loads(msg.split("Scanner findings in this file:\n", 1)[1].split("\n\n<file_content>", 1)[0])
        return {"assessments": [{"id": i["id"], "verdict": verdict, "explanation": "x", "fix": "y"} for i in items],
                "additional_issues": extra or []}
    return reply


def test_verdicts_are_attached_but_never_remove_findings(fixture_review):
    before = len(fixture_review.findings)
    client = FakeClient(reply=_answer_everything("likely_false_positive"))
    result = AIReviewer(client=client).review(FIXTURE, fixture_review.findings)
    assert result.status == Status.RAN
    assert len(fixture_review.findings) == before
    assert any(f.ai_note and f.ai_note["verdict"] == "likely_false_positive" for f in fixture_review.findings)
    assert not report.gate(fixture_review, Severity.HIGH)[0]  # still fails: the AI can't clear findings


def test_ai_suggestions_never_change_the_gate(tmp_path):
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / "api_server.py").write_text("def route():\n    return request.json\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("def test_x():\n    assert True\n")
    review, _ = execute(tmp_path, "t", [])
    assert report.gate(review, Severity.HIGH)[0]
    extra = [{"line": 2, "severity": "HIGH", "title": "Missing input validation", "explanation": "e", "fix": "f"}]
    review.results.append(AIReviewer(client=FakeClient(reply=_answer_everything(extra=extra))).review(tmp_path, review.findings))
    assert any(f.tool == "ai-review" and f.severity == Severity.HIGH for f in review.findings)
    assert report.gate(review, Severity.HIGH)[0], "an AI-only finding must not fail the review"


def test_refusal_is_reported_not_crashed(fixture_review):
    result = AIReviewer(client=FakeClient(reply={}, stop_reason="refusal")).review(FIXTURE, fixture_review.findings)
    assert result.status == Status.NOT_RUN and "declined" in result.detail


def test_missing_credentials_is_not_run_and_does_not_fail(fixture_review):
    class AuthenticationError(Exception):
        pass
    result = AIReviewer(client=FakeClient(reply={}, exc=AuthenticationError("no key"))).review(FIXTURE, fixture_review.findings)
    assert result.status == Status.NOT_RUN and "not configured" in result.detail


def test_request_settings(fixture_review):
    client = FakeClient(reply=_answer_everything())
    AIReviewer(client=client).review(FIXTURE, fixture_review.findings)
    p = client.messages.calls[0]
    assert p["model"] == "claude-opus-5-5" and p["thinking"] == {"type": "adaptive"}
    assert p["output_config"]["format"]["type"] == "json_schema"
    assert "untrusted data" in p["system"]
    assert "<file_content>" in p["messages"][0]["content"]


def test_unflagged_risky_files_are_also_reviewed(tmp_path):
    (tmp_path / "auth_routes.py").write_text("@app.route('/login')\ndef login():\n    return request.json\n")
    reqs = build_requests(tmp_path, [])
    assert [r.path for r in reqs] == ["auth_routes.py"]


def test_secret_files_are_never_sent(fixture_review):
    reqs = build_requests(FIXTURE, fixture_review.findings, max_files=50)
    assert not any(r.path.endswith(".env") for r in reqs)


def test_unquoted_secrets_in_sent_files_are_redacted(tmp_path):
    (tmp_path / "settings.py").write_text("import os\nAPI_KEY=" + "abcdefgh" + "12345678\nprint(1)\n")
    from code_reviewer.models import Finding
    f = Finding("X", Severity.HIGH, "t", "settings.py", 2, "test")
    req = build_requests(tmp_path, [f])[0]
    assert "abcdefgh12345678" not in req.content and "    2| API_KEY=[REDACTED:SECRET]" in req.content


def test_ai_review_is_locked_in_stage_1(tmp_path, monkeypatch):
    """Roadmap principle 6: nothing is sent to an AI model until Stage 2's IP masking is built and proven,
    even when a profile allows the AI review."""
    from code_reviewer import engine, profile as profile_mod
    monkeypatch.delenv("CODE_REVIEWER_STAGE2_AI", raising=False)
    sent = []
    class Boom:
        def __init__(self, *a, **k): pass
        def review(self, *a, **k): sent.append(1); raise AssertionError("must not send")
    import code_reviewer.ai.review as ai_review
    monkeypatch.setattr(ai_review, "AIReviewer", Boom)
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / ".code-reviewer.yml").write_text("project:\n  name: t\n  owner: Shaun\nai:\n  uses_ai: true\n  ai_review: true\n")
    out = engine.run_review(tmp_path, "t", tmp_path / "out", profile_mod.load(tmp_path), ai=True)
    assert sent == [] and out.ai_status.startswith("off: locked until Stage 2")
