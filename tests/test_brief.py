"""New projects: the new-or-existing question, the project brief, its advice, the plan and the profile it fills in."""

import json
import re
import secrets

import pytest
import yaml
from fastapi.testclient import TestClient

from code_reviewer import brief, policy, profile
from code_reviewer.app.jobs import profile_from_text
from code_reviewer.app.server import create_app
from code_reviewer.models import Severity

ADMIN_PW = secrets.token_urlsafe(16)


@pytest.fixture
def web(tmp_path):
    app = create_app("web", tmp_path)
    app.state.users.add("shaun", ADMIN_PW, admin=True)
    c = TestClient(app)
    c.post("/login", data={"username": "shaun", "password": ADMIN_PW})
    return app, c


def _csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def _create(c, name, kind):
    r = c.post("/projects", data={"name": name, "csrf": _csrf(c.get("/").text), "kind": kind}, follow_redirects=False)
    assert r.status_code == 303, r.text[:300]
    return r.headers["location"].split("/")[2].split("?")[0]


def _save_brief(c, pid, answers: dict):
    data = {"csrf": _csrf(c.get(f"/projects/{pid}").text), **answers}
    return c.post(f"/projects/{pid}/brief", data=data, follow_redirects=False)


FULL = {
    "summary": "An online portal where policyholders submit and track insurance claims",
    "problem": "Policyholders phone the call centre to submit claims and wait days for news; it costs 40 staff hours a week.",
    "goals": "Claims settled in 2 days instead of 10", "owner": "Jane Doe, Head of Claims",
    "audience": "both", "user_groups": ["staff", "customers"],
    "roles": "Customer: submit and see own claims\nAssessor: approve claims\nAdmin: manage users and settings",
    "regions": ["ZA", "EU"], "sign_in": ["password"], "mfa_admin": "yes", "mvp_features": "Submit a claim\nTrack it",
    "capabilities": ["uploads", "approvals"], "data_kinds": ["contact", "health", "financial"],
    "uses_ai": "yes", "ai_providers": "Anthropic", "ai_models": "claude-opus-5-5",
    "services": "Email: Postmark\nSMS: Clickatell (bulk)", "hosting": "cloud", "hosting_region": "ZA",
}


def _profile(app, pid) -> profile.Profile:
    return profile_from_text(app.state.store.profile_text(pid))


# --- the question when a project is added ----------------------------------------------------------------------

def test_adding_a_project_asks_new_or_existing(web):
    app, c = web
    home = c.get("/").text
    assert "Is this a new or an existing project?" in home
    assert home.count('name="kind"') == 2 and 'value="existing" required' in home and 'value="new" required' in home
    for kind in ("", "maybe"):
        r = c.post("/projects", data={"name": "Typed Name", "csrf": _csrf(home), "kind": kind})
        assert r.status_code == 400 and "Choose whether this is a new or an existing project." in r.text
        assert 'value="Typed Name"' in r.text          # what was typed is not lost
    assert app.state.store.projects() == []


def test_existing_project_goes_to_the_review_page_without_a_stage_dropdown(web):
    app, c = web
    pid = _create(c, "Old System", "existing")
    page = c.get(f"/projects/{pid}?new=1").text
    assert "Review the code" in page and "Start review" in page and "Project brief" not in page
    assert 'name="stage"' not in page and "Existing project (already built)" not in page
    assert _profile(app, pid).stage == "existing" and app.state.store.project(pid)["kind"] == "existing"
    assert "<td class=\"muted\">Existing</td>" in c.get("/").text


def test_new_project_goes_to_the_brief_page(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    page = c.get(f"/projects/{pid}?new=1").text
    assert "New project · planning" in page and "Project brief" in page and "0 of 16" in page
    assert "Save the brief to see what is missing" in page and "Open the plan" in page
    assert "Review the code" in page and "when the first code is written" in page   # still there for later
    assert 'name="stage"' not in page
    for s in brief.SECTIONS:
        assert f'id="s-{s.key}"' in page
    for q in brief.QUESTIONS:
        assert f'id="q-{q}"' in page
    assert _profile(app, pid).stage == "new"
    assert "New (planning)" in c.get("/").text


def test_projects_made_before_the_question_still_open_as_before(web):
    app, c = web
    pid = app.state.store.create_project("Legacy", profile.render({"name": "Legacy", "stage": "new", "owner": "o"}))
    meta = app.state.store.project(pid)
    meta.pop("kind")
    (app.state.store._pdir(pid) / "project.json").write_text(json.dumps(meta))
    page = c.get(f"/projects/{pid}").text
    assert "Start review" in page and "Project brief" not in page
    c.post(f"/projects/{pid}/profile-form", data={"csrf": _csrf(page), "owner": "o", "exposure": "internal"})
    assert _profile(app, pid).stage == "new"     # its stage is kept, not reset, now the dropdown is gone


# --- the brief fills in the profile -----------------------------------------------------------------------------

def test_saving_the_brief_fills_in_the_profile(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    r = _save_brief(c, pid, FULL)
    assert r.status_code == 303 and r.headers["location"] == f"/projects/{pid}?brief_saved=1#advice"
    p = _profile(app, pid)
    assert p.owner == "Jane Doe, Head of Claims" and p.description.startswith("An online portal")
    assert p.stage == "new" and p.exposure == "public" and p.users == ["staff", "customers"]
    assert p.data == {"personal_information": True, "special_personal_information": True, "children": False,
                      "financial": True, "card_payments": False}
    assert p.regions == ["ZA", "EU"] and p.ai["uses_ai"] is True
    assert p.approved_providers == ["Anthropic"] and p.approved_models == ["claude-opus-5-5"]
    assert p.approved_services == ["Postmark", "Clickatell"] and p.strictness == "strict"
    assert policy.gate_for(p) == Severity.MED
    page = c.get(f"/projects/{pid}?brief_saved=1").text
    assert "Brief saved." in page and "Filled in from the project brief" in page and "Postmark, Clickatell" in page
    log = (app.state.store.root / "audit.log").read_text()
    assert '"action": "brief-saved"' in log


def test_profile_only_settings_survive_a_brief_save(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    page = c.get(f"/projects/{pid}").text
    c.post(f"/projects/{pid}/profile-form", data={"csrf": _csrf(page), "routes": "/billing", "staff_routes": "/reports",
                                                  "skip": "vendor", "notes": "keep me", "test_code": "strict"})
    _save_brief(c, pid, FULL)
    p = _profile(app, pid)
    assert p.sensitive_routes == ["/billing"] and p.staff_only_routes == ["/reports"] and p.skip_paths == ["vendor"]
    assert p.notes == "keep me" and p.test_code == "strict" and p.owner == "Jane Doe, Head of Claims"


def test_an_unfinished_brief_never_makes_the_review_more_lenient(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    before = _profile(app, pid)
    _save_brief(c, pid, {"summary": "Something for someone"})
    p = _profile(app, pid)
    assert p.data.get("personal_information") is True and p.ai.get("uses_ai") is True
    assert p.exposure == before.exposure and p.stage == "new" and p.strictness == "strict"


def test_no_ai_in_the_brief_means_any_ai_in_the_code_is_flagged(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    _save_brief(c, pid, {**FULL, "uses_ai": "no"})
    p = _profile(app, pid)
    assert p.ai["uses_ai"] is False and p.approved_providers is None and p.approved_models is None
    assert any("AI providers or models are filled in" in a["text"] for a in brief.advice({**FULL, "uses_ai": "no"}))


def test_the_profile_form_cannot_override_the_brief_on_a_new_project(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    _save_brief(c, pid, FULL)
    page = c.get(f"/projects/{pid}").text
    form = page[page.index(f'action="/projects/{pid}/profile-form"'):]
    form = form[:form.index("</form>")]
    assert 'name="exposure"' not in form and 'name="owner"' not in form and 'name="gate"' not in form
    assert 'name="routes"' in form and 'name="ai_review"' in form
    c.post(f"/projects/{pid}/profile-form", data={"csrf": _csrf(page), "exposure": "internal", "owner": "Someone",
                                                  "gate": "standard", "routes": "/export"})
    p = _profile(app, pid)
    assert p.exposure == "public" and p.owner == "Jane Doe, Head of Claims" and p.strictness == "strict"
    assert p.sensitive_routes == ["/export"]


def test_editing_the_profile_file_puts_the_brief_settings_back_and_says_so(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    _save_brief(c, pid, FULL)
    text = app.state.store.profile_text(pid).replace("exposure: public", "exposure: internal") \
        .replace("sensitive_routes: []", "sensitive_routes: [/billing]")
    r = c.post(f"/projects/{pid}/profile", data={"csrf": _csrf(c.get(f"/projects/{pid}").text), "profile_text": text},
               follow_redirects=False)
    assert "from_brief=exposure" in r.headers["location"]
    p = _profile(app, pid)
    assert p.exposure == "public" and p.sensitive_routes == ["/billing"]
    page = c.get(r.headers["location"]).text
    assert "brief's answers were kept: Who can reach it" in page


def test_editing_the_profile_file_of_an_existing_project_keeps_it_existing(web):
    app, c = web
    pid = _create(c, "Old System", "existing")
    text = app.state.store.profile_text(pid).replace("stage: existing", "stage: new")
    c.post(f"/projects/{pid}/profile", data={"csrf": _csrf(c.get(f"/projects/{pid}").text), "profile_text": text})
    assert _profile(app, pid).stage == "existing"


def test_brief_routes_check_the_form_token_and_the_kind_of_project(web):
    app, c = web
    new, old = _create(c, "Claims App", "new"), _create(c, "Old System", "existing")
    assert c.post(f"/projects/{new}/brief", data={"csrf": "forged", **FULL}).status_code == 403
    assert app.state.store.brief(new) == {}
    assert _save_brief(c, old, FULL).status_code == 400
    assert c.get(f"/projects/{old}/plan").status_code == 404 and c.get(f"/projects/{old}/plan.md").status_code == 404
    assert c.get("/projects/nope/plan").status_code == 404


def test_answers_are_checked_and_trimmed():
    class Form(dict):
        def getlist(self, k):
            v = self.get(k, [])
            return v if isinstance(v, list) else [v]
    b = brief.from_form(Form({"audience": "everyone", "user_groups": ["staff", "aliens", "staff"], "uses_ai": "maybe",
                              "summary": "x" * 1000, "problem": "y" * 9000, "mfa_admin": "yes"}))
    assert b["audience"] == "" and b["user_groups"] == ["staff"] and b["uses_ai"] == "" and b["mfa_admin"] == "yes"
    assert len(b["summary"]) == brief.MAX_TEXT and len(b["problem"]) == brief.MAX_LONG
    assert set(b) == set(brief.QUESTIONS)


def test_names_that_would_break_the_profile_file_are_cleaned():
    a = brief.profile_answers({"uses_ai": "yes", "ai_providers": "Anthropic: [main], OpenAI",
                               "services": "Storage: AWS S3 [eu-west-1]\nPayments: PayFast, Peach Payments\nnone"},
                              {"name": "X"})
    text = profile.render(a)
    yaml.safe_load(text)                                   # still valid YAML
    p = profile_from_text(text)
    assert p.approved_providers == ["Anthropic", "OpenAI"]           # notes in brackets are not part of a name
    assert p.approved_services == ["AWS S3", "PayFast", "Peach Payments"]
    assert profile._ylist("a: b, c]") == "['a: b', 'c]']"


# --- advice -----------------------------------------------------------------------------------------------------

def _texts(b, level=None):
    return [a["text"] for a in brief.advice(b) if level is None or a["level"] == level]


def test_advice_lists_every_unanswered_essential_question_and_is_the_same_every_time():
    empty = brief.advice({})
    assert empty == brief.advice({})
    must = [a["key"] for a in empty if a["level"] == "must"]
    assert must == [q.key for q in brief.QUESTIONS.values() if q.need == brief.ESSENTIAL and not q.when]
    assert brief.progress({})["done"] == 0 and not brief.progress(FULL)["complete"]


def test_personal_information_brings_the_popia_questions():
    without = {**FULL, "data_kinds": ["none"]}
    assert "data_purpose" not in [a["key"] for a in brief.advice(without)]
    keys = [a["key"] for a in brief.advice(FULL) if a["level"] == "must"]
    for k in ("data_purpose", "data_sources", "retention", "marketing", "automated_decisions", "special_ground"):
        assert k in keys
    assert "children_consent" in [a["key"] for a in brief.advice({**FULL, "user_groups": ["children"]})]
    assert "decision_safeguards" in [a["key"] for a in brief.advice({**FULL, "automated_decisions": "yes"})]
    assert "marketing_consent" in [a["key"] for a in brief.advice({**FULL, "marketing": "yes"})]


def test_advice_catches_contradictions():
    assert any("marked internal" in t for t in _texts({"audience": "internal", "user_groups": ["staff", "public"]}, "must"))
    assert any("only user group is staff" in t for t in _texts({"audience": "external", "user_groups": ["staff"]}))
    assert any("Children use it" in t for t in _texts({"user_groups": ["children"], "data_kinds": ["contact"]}, "must"))
    assert any("ticked together" in t for t in _texts({"data_kinds": ["none", "contact"]}, "must"))
    assert any("nobody signs in" in t for t in _texts({"data_kinds": ["contact"], "sign_in": ["none"]}, "must"))
    assert any("card payments are not ticked" in t for t in _texts({"capabilities": ["payments"]}))


def test_advice_points_out_thin_answers():
    b = {"summary": "A portal", "problem": "Too slow today.", "goals": "Make it better and faster",
         "roles": "Customer: own claims", "user_groups": ["staff", "customers"], "target_date": "2020-01-01",
         "mvp_features": "\n".join(f"Feature {i}" for i in range(15))}
    t = " ".join(_texts(b))
    for phrase in ("summary is very short", "problem description is thin", "None of the goals has a number",
                   "No role manages users", "only 1 role", "has already passed", "15 must-have features"):
        assert phrase in t


def test_prohibited_and_high_risk_ai():
    stop = brief.advice({**FULL, "ai_prohibited": ["social_scoring"]})
    assert stop[0]["level"] == "stop" and "Prohibited AI practice" in stop[0]["text"] and "Art 5" in stop[0]["why"]
    high = _texts({**FULL, "ai_high_risk": ["credit"], "ai_human_review": "no", "ai_acts": "yes"}, "must")
    assert any("High-risk AI use" in t for t in high) and any("acts on its own" in t for t in high)
    plan = brief.to_markdown(brief.plan({**FULL, "ai_prohibited": ["social_scoring"]}, "X", "2026-12-08"))
    assert "Stop: the brief describes a prohibited AI practice" in plan and "must not be built" in plan


def test_cross_border_and_sector_advice():
    abroad = brief.advice({**FULL, "hosting_region": "US"})
    assert any(a["key"] == "transfer_basis" and a["level"] == "must" for a in abroad)
    assert any("s57" in a["why"] for a in abroad)
    t = " ".join(_texts({**FULL, "sector": ["credit", "insurance"], "data_kinds": ["cards"]}))
    assert "National Credit Act" in t and "FAIS" in t and "hosted page" in t


# --- the plan -----------------------------------------------------------------------------------------------------

def test_plan_covers_the_brief_and_cannot_be_turned_into_markup(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    _save_brief(c, pid, {**FULL, "team": "<script>alert(1)</script>", "non_goals": "# not a heading\n1. not a list"})
    page = c.get(f"/projects/{pid}/plan").text
    assert "<script>alert(1)" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "Product and development plan: Claims App" in page and "Phase 0: Agree the brief" in page
    md = c.get(f"/projects/{pid}/plan.md")
    assert md.headers["content-disposition"] == f'attachment; filename="{pid}-plan.md"'
    text = md.text
    assert r"\<script\>alert(1)\</script\>" in text and r"- \# not a heading" in text and r"- 1\. not a list" in text
    for heading in ("## 1. The product", "## 2. Users and access", "## 4. Information and privacy", "## 5. AI",
                    "## 6. Security requirements", "## 8. Roadmap", "## 9. Open questions and advice"):
        assert heading in text
    assert "| Customer | submit and see own claims |" in text
    assert "- [ ] Build: Submit a claim (with tests)" in text
    assert "File uploads: type and size limits" in text and "nobody may approve their own request" in text
    assert "OWASP ASVS 5.0 Level 2" in text and "personal information impact assessment" in text


def test_plan_without_personal_information_or_ai_leaves_those_parts_out():
    b = {**FULL, "data_kinds": ["none"], "uses_ai": "no", "audience": "internal", "user_groups": ["staff"]}
    text = brief.to_markdown(brief.plan(b, "Tool", "2026-12-08"))
    assert "## 5. AI" not in text and "No information about people is planned." in text
    assert "OWASP ASVS 5.0 Level 1" in text and "impact assessment done and signed" not in text
