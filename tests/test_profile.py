"""Project profile, the two project stages, the one-command run and the plain-English summary."""

import json
from pathlib import Path

from code_reviewer import baseline, profile, report, summary
from code_reviewer.cli import execute, main
from code_reviewer.models import Severity


def _project(tmp_path, profile_text=None, files=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n")
    for name, text in (files or {}).items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    if profile_text is not None:
        (tmp_path / ".code-reviewer.yml").write_text(profile_text)
    return tmp_path


def _answers(**over):
    a = dict(name="Demo", owner="Shaun", description="test", stage="existing", exposure="internal", users="staff",
             personal="y", special="n", children="n", financial="n", cards="n", regions="ZA", uses_ai="y",
             providers="Anthropic", models="claude-opus-5-5", ai_review="n", services="Anthropic")
    a.update(over)
    return a


def test_rendered_profile_loads_back():
    p_text = profile.render(_answers(regions="ZA, EU", cards="y"))
    import yaml
    raw = yaml.safe_load(p_text)
    assert raw["ai"]["approved_models"] == ["claude-opus-5-5"] and raw["data"]["card_payments"] is True


def test_profile_regulations(tmp_path):
    _project(tmp_path, profile.render(_answers(regions="ZA, EU", cards="y", special="y")))
    regs = profile.load(tmp_path).applicable_regulations()
    assert any("GDPR" in r for r in regs) and any("PCI" in r for r in regs) and any("s26" in r for r in regs)


def test_missing_profile_is_a_finding_and_ai_stays_off(tmp_path):
    _project(tmp_path)
    prof = profile.load(tmp_path)
    assert not prof.present and not prof.ai_review_allowed
    review, _ = execute(tmp_path, "t", [], prof)
    assert any(f.rule_id == "PROFILE-MISSING" for f in review.findings)


def test_unapproved_model_and_provider_are_findings(tmp_path):
    code = 'import openai\nclient = openai.OpenAI()\nclient.chat.completions.create(model="gpt-4o-mini", messages=[])\n' \
           'URL = "https://api.openai.com/v1"\nGOOD = "claude-opus-5-5"\n'
    _project(tmp_path, profile.render(_answers()), {"ai.py": code})
    review, _ = execute(tmp_path, "t", [])
    ids = {f.rule_id: f for f in review.findings}
    assert ids["PROFILE-UNAPPROVED-MODEL"].title.endswith("gpt-4o-mini")
    assert "OpenAI" in ids["PROFILE-UNAPPROVED-AI-PROVIDER"].title
    assert not any(f.rule_id == "PROFILE-UNAPPROVED-MODEL" and "claude" in f.title for f in review.findings)


def test_unapproved_service_is_a_finding(tmp_path):
    _project(tmp_path, profile.render(_answers()), {"db.py": 'URL = "https://abc.supabase.co"\n'})
    review, _ = execute(tmp_path, "t", [])
    assert any(f.rule_id == "PROFILE-UNAPPROVED-SERVICE" and "Supabase" in f.title for f in review.findings)


def test_profile_sensitive_routes_need_login(tmp_path):
    prof = profile.render(_answers()).replace("sensitive_routes: []", "sensitive_routes: [/billing]")
    js = 'app.get("/billing/invoices", async (req, res) => { res.json([]) });\n' \
         'app.get("/about", async (req, res) => { res.json({}) });\n'
    _project(tmp_path, prof, {"server.js": js})
    review, _ = execute(tmp_path, "t", [])
    hits = [f for f in review.findings if f.rule_id == "TF-PROJECT-ROUTE-NO-AUTH"]
    assert [f.line for f in hits] == [1]


def test_new_projects_are_stricter(tmp_path, monkeypatch):
    _project(tmp_path, profile.render(_answers(stage="new")), {"app.py": "DEBUG = True\n"})
    code = main([str(tmp_path), "--out", str(tmp_path / "out"), "--no-ai"])
    assert code == 1  # a MED finding fails a new project
    _project(tmp_path, profile.render(_answers(stage="existing")))
    assert main([str(tmp_path), "--out", str(tmp_path / "out2"), "--no-ai"]) == 1   # strict is the default
    _project(tmp_path, profile.render(_answers(stage="existing", gate="standard")))
    assert main([str(tmp_path), "--out", str(tmp_path / "out3"), "--no-ai"]) == 0   # only by the owner's choice


def test_blockers_can_never_be_parked(tmp_path):
    _project(tmp_path, profile.render(_answers()), {"keys.py": 'import json\njson.dump(k, open("api_keys.json", "w"))\n'})
    review, _ = execute(tmp_path, "t", [])
    blocker = next(f for f in review.findings if f.severity == Severity.BLOCKER)
    (tmp_path / baseline.BASELINE_FILE).write_text(json.dumps({"accepted": [
        {"fingerprint": blocker.fingerprint, "rule_id": blocker.rule_id, "reason": "later", "owner": "Shaun",
         "expires": "2099-01-01"}]}))
    again, _ = execute(tmp_path, "t", [])
    assert blocker.fingerprint in {f.fingerprint for f in again.findings}


def test_existing_project_gets_a_known_issues_draft(tmp_path):
    _project(tmp_path, profile.render(_answers()), {"net.py": "import requests\nrequests.get('https://x', verify=False, timeout=3)\n"})
    out = tmp_path / "out"
    assert main([str(tmp_path), "--out", str(out), "--no-ai"]) == 1
    draft = json.loads((out / "known-issues-draft.json").read_text())
    assert draft["accepted"] and all(e["owner"] == "" for e in draft["accepted"])


def test_interactive_setup_writes_a_profile(tmp_path):
    replies = iter(["", "Shaun", "Demo app", "new", "public", "staff, customers", "y", "n", "n", "n", "n",
                    "ZA", "y", "Anthropic", "claude-opus-5-5", "y", "Anthropic, Atlassian",
                    "strict", "strict", "vendor, docs/generated"])
    profile.interactive_init(tmp_path, ask=lambda _q: next(replies), say=lambda *_: None)
    p = profile.load(tmp_path)
    assert p.present and p.stage == "new" and p.is_public and p.owner == "Shaun"
    assert p.approved_services == ["Anthropic", "Atlassian"] and p.ai_review_allowed
    assert p.strictness == "strict" and p.test_code == "strict" and p.skip_paths == ["vendor", "docs/generated"]
    assert p.description == "Demo app"   # it used to be lost when the profile was read back


def _effects_review(tmp_path, files, **answers):
    _project(tmp_path, profile.render(_answers(**answers)), files)
    prof = profile.load(tmp_path)
    review, _ = execute(tmp_path, "t", [], prof)
    return review


def test_internet_facing_raises_reachable_weaknesses_and_requires_protections(tmp_path):
    files = {"server.js": "const express = require('express');\nconst app = express();\n"
                          "app.use(require('cors')({origin: '*'}));\napp.get('/x', (req, res) => res.send('ok'));\n"}
    internal = _effects_review(tmp_path / "a", files, exposure="internal")
    public = _effects_review(tmp_path / "b", files, exposure="public")
    ids_internal = {f.rule_id for f in internal.findings}
    ids_public = {f.rule_id for f in public.findings}
    assert "PROFILE-PUBLIC-NO-SECURITY-HEADERS" in ids_public and "PROFILE-PUBLIC-NO-SECURITY-HEADERS" not in ids_internal
    assert any("Internet-facing" in e for e in public.profile_effects)
    assert not any("Internet-facing" in e for e in internal.profile_effects)


def test_undeclared_ai_use_is_flagged(tmp_path):
    files = {"bot.py": "import anthropic\nclient = anthropic.Anthropic()\n"}
    review = _effects_review(tmp_path, files, uses_ai="n", providers="", models="")
    hit = [f for f in review.findings if f.rule_id == "PROFILE-AI-UNDECLARED"]
    assert hit and hit[0].severity == Severity.HIGH and "Anthropic" in hit[0].title


def test_card_numbers_are_blockers_when_the_project_takes_payments(tmp_path):
    real_looking = "4" + "539" + "1488" + "0343" + "6467"   # passes Luhn; built at run time, not a test card
    files = {"seed.py": f"CARD = '{real_looking}'\nTEST = '4242424242424242'\n"}
    plain = _effects_review(tmp_path / "a", files)
    cards = _effects_review(tmp_path / "b", files, cards="y")
    p = [f for f in plain.findings if f.rule_id == "PII-CARD-NUMBER"]
    c = [f for f in cards.findings if f.rule_id == "PII-CARD-NUMBER"]
    assert len(p) == 1 and p[0].severity == Severity.HIGH        # the published test card is not reported
    assert len(c) == 1 and c[0].severity == Severity.BLOCKER and "PCI-3" in c[0].regulations


def test_eu_users_add_gdpr_and_sensitive_data_raises_privacy(tmp_path):
    files = {"app.py": "import logging\nlog = logging.getLogger()\ndef f(user):\n    log.info('user %s', user.email)\n"}
    review = _effects_review(tmp_path, files, regions="ZA, EU", special="y")
    priv = [f for f in review.findings if f.category == "privacy"]
    assert priv and all("GDPR-32" in f.regulations for f in priv)
    assert all(f.severity >= Severity.HIGH for f in priv)
    assert any("GDPR" in e for e in review.profile_effects) and any("special" in e for e in review.profile_effects)


def test_skip_paths_and_strict_test_code(tmp_path):
    files = {"legacy/lib.js": "eval(userInput)\n", "tests/t.spec.js": "new Function(code)()\n"}
    relaxed = _effects_review(tmp_path / "a", files)
    strict = _effects_review(tmp_path / "b", files, skip="legacy", test_code="strict")
    assert any(f.file.startswith("legacy/") for f in relaxed.findings)
    assert not any(f.file.startswith("legacy/") for f in strict.findings)
    rel_eval = [f for f in relaxed.findings if f.rule_id == "TF-JS-EVAL" and f.file.startswith("tests/")]
    str_eval = [f for f in strict.findings if f.rule_id == "TF-JS-EVAL" and f.file.startswith("tests/")]
    assert rel_eval and rel_eval[0].severity == Severity.LOW
    assert str_eval and str_eval[0].severity == Severity.HIGH


def test_strict_profile_fails_at_med(tmp_path):
    from code_reviewer import policy
    _project(tmp_path, profile.render(_answers(gate="strict")), {})
    assert policy.gate_for(profile.load(tmp_path)) == Severity.MED
    _project(tmp_path / "d", profile.render(_answers()), {})
    assert policy.gate_for(profile.load(tmp_path / "d")) == Severity.MED       # strict is the default
    _project(tmp_path / "s", profile.render(_answers(gate="standard")), {})
    assert policy.gate_for(profile.load(tmp_path / "s")) == Severity.HIGH      # only when the owner chooses it


def test_summary_is_plain_and_complete(tmp_path):
    files = {"server.js": 'const helmet = require("helmet");\napp.use(helmet());\n'
                          'app.post("/db/query", async (req, res) => { res.json(await pool.query(req.body.sql)); });\n'}
    _project(tmp_path, profile.render(_answers(exposure="public")), files)
    prof = profile.load(tmp_path)
    review, _ = execute(tmp_path, "t", [], prof)
    passed, reasons = report.gate(review, Severity.HIGH)
    text = summary.write(review, passed, reasons, prof, Severity.HIGH)
    for heading in ("## The result", "## What must be fixed", "## Threats and security concerns",
                    "## What should be fixed or checked", "## What was checked", "## What is working well",
                    "## Worth improving, even if the review passed", "## Where the project sends data",
                    "## Compliance", "## What this review could not do"):
        assert heading in text
    assert "**Blocked.**" in text and "without logging in" in text and "What they are:" in text
    assert "Security headers are set" in text          # a strength
    assert "Rate limiting" in text                     # an improvement for a public web app
    assert "```" not in text                           # no code in the plain summary
