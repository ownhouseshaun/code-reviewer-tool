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
    "project_type": "web_app", "journeys": "Customer submits a claim with photos\nAssessor approves a claim",
    "team": "Thandi: developer: 40\nSipho: developer: 20\nJane: product owner", "target_date": "2027-09-30",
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
    total = brief.progress({})["total"]
    assert "New project · planning" in page and "Project brief" in page and f"0 of {total}" in page and total == 18
    assert "Save the brief to see what is missing" in page and "Open the plan" in page
    assert "Review the code" in page and "when the first code is written" in page   # still there for later
    assert 'name="stage"' not in page
    for s in brief.SECTIONS:
        assert f'id="s-{s.key}"' in page
    for q in brief.QUESTIONS.values():          # only the questions that apply are shown, each listed in "_q"
        shown = brief.applies(q, {})
        assert (f'id="q-{q.key}"' in page) == shown and (f'name="_q" value="{q.key}"' in page) == shown
    assert 'id="q-ai_purpose"' not in page and 'id="q-data_purpose"' not in page and 'id="q-journeys"' in page
    assert "List the must-have features (section 3) to get a dated timeline." in page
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
    assert must == [q.key for q in brief.QUESTIONS.values()
                    if brief.applies(q, {}) and brief.need_of(q, {}) == brief.ESSENTIAL]
    assert "roles" in must and "project_type" in must and "data_purpose" not in must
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
                   "Nobody manages users or settings", "but only 1 type", "has already passed",
                   "15 must-have features"):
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
    assert "Sprint plan" in page and "How the timeline was worked out" in page
    md = c.get(f"/projects/{pid}/plan.md")
    assert md.headers["content-disposition"] == f'attachment; filename="{pid}-plan.md"'
    text = md.text
    assert r"\<script\>alert(1)\</script\>" in text and r"- \# not a heading" in text and r"- 1\. not a list" in text
    headings = re.findall(r"^## (.+)$", text, re.M)
    assert headings == ["1. Summary", "2. The problem and the goals", "3. Users and what they do",
                        "4. Scope and priorities", "5. Timeline", "6. Team and ways of working",
                        "7. Architecture and technology", "8. Engineering standards", "9. Security requirements",
                        "10. Information and privacy", "11. AI", "12. Quality targets", "13. Risks",
                        "14. Checklist for each phase", "15. Open questions and advice",
                        "16. How the Code Reviewer will check this project"]
    assert "| Customer | submit and see own claims |" in text
    assert "- [ ] Build: Submit a claim (with tests)" in text
    assert "File uploads: type and size limits" in text and "nobody may approve their own request" in text
    assert "OWASP ASVS 5.0 Level 2" in text and "personal information impact assessment" in text


def test_plan_without_personal_information_or_ai_leaves_those_parts_out():
    b = {**FULL, "data_kinds": ["none"], "uses_ai": "no", "audience": "internal", "user_groups": ["staff"]}
    text = brief.to_markdown(brief.plan(b, "Tool", "2026-12-08"))
    assert not re.search(r"^## \d+\. AI$", text, re.M) and "No information about people is planned." in text
    assert "## 11. Quality targets" in text
    assert "OWASP ASVS 5.0 Level 1" in text and "impact assessment done and signed" not in text


# --- only the questions that apply are asked, and answers are never lost ----------------------------------------

class _Form(dict):
    def getlist(self, k):
        v = self.get(k, [])
        return v if isinstance(v, list) else [v]


def test_questions_that_are_not_shown_keep_their_earlier_answers():
    before = {**brief.from_form(_Form(FULL)), "ai_purpose": "Summarise claims for assessors"}
    shown = [q.key for q in brief.QUESTIONS.values() if brief.applies(q, {**before, "uses_ai": "no"})]
    after = brief.from_form(_Form({"_q": shown, **FULL, "uses_ai": "no"}), before)
    assert after["uses_ai"] == "no" and after["ai_purpose"] == "Summarise claims for assessors"
    assert after["ai_providers"] == "Anthropic"
    # A question that was shown and left empty is cleared: that is the person's answer.
    cleared = brief.from_form(_Form({"_q": ["summary"], "summary": ""}), before)
    assert cleared["summary"] == "" and cleared["owner"] == FULL["owner"]
    # A form without "_q" (an older page, or a script) is read in full, as before.
    assert brief.from_form(_Form({"summary": "x"}), before)["owner"] == ""


def test_ai_follow_up_questions_appear_only_once_ai_is_used(web):
    app, c = web
    pid = _create(c, "Claims App", "new")
    _save_brief(c, pid, {**FULL, "uses_ai": "no"})
    page = c.get(f"/projects/{pid}").text
    assert 'id="q-uses_ai"' in page and 'id="q-ai_purpose"' not in page and 'id="q-ai_high_risk"' not in page
    _save_brief(c, pid, {**FULL, "_q": [q for q in brief.QUESTIONS if f'id="q-{q}"' in page], "uses_ai": "yes"})
    page = c.get(f"/projects/{pid}").text
    assert 'id="q-ai_purpose"' in page and 'id="q-ai_about_people"' in page
    assert 'id="q-ai_high_risk"' not in page            # only when the AI decides about or analyses people
    assert app.state.store.brief(pid)["ai_providers"] == "Anthropic"   # kept while the AI questions were hidden
    assert 'Asked because it uses AI.' in page


def test_which_questions_apply():
    cond = brief._conditions
    assert not cond({"data_kinds": ["confidential"]})["personal"]          # company IP is not personal information
    assert cond({"data_kinds": ["confidential", "hr"]})["personal"]
    assert cond({})["accounts"] and cond({})["staff_accounts"]             # unanswered: the stricter reading
    assert not cond({"sign_in": ["none"]})["accounts"] and not cond({"sign_in": ["api_key"]})["staff_accounts"]
    assert not cond({"uses_ai": "yes"})["ai_people"]
    assert cond({"uses_ai": "yes", "ai_about_people": "yes"})["ai_people"]
    assert cond({"uses_ai": "yes", "ai_high_risk": ["credit"]})["ai_people"]   # an answer already given stays visible
    assert not cond({"uses_ai": "no", "ai_about_people": "yes"})["ai_people"]
    assert cond({"methodology": "scrum"})["sprints"] and not cond({"methodology": "kanban"})["sprints"]
    region = brief.QUESTIONS["hosting_region"]
    assert brief.need_of(region, {}) == brief.RECOMMENDED
    assert brief.need_of(region, {"data_kinds": ["contact"]}) == brief.ESSENTIAL


# --- the timeline ---------------------------------------------------------------------------------------------------

from datetime import date, timedelta  # noqa: E402

MONDAY = date(2027, 1, 4)


def test_features_and_sizes():
    assert brief.features("Book leave (M)\n- Approve [s]\nExport for payroll (XL).\nSign in") == [
        ("Book leave", "M"), ("Approve", "S"), ("Export for payroll", "XL"), ("Sign in", "")]
    assert brief.effort(brief.features("A (S)\nB (L)\nC")) == 3 + 12 + 5


def test_team_lines():
    t = brief.team("Shaun: product owner and developer: 20\nThandi - developer - 40h\nJane: product owner\n"
                   "Claude (Anthropic): AI coding assistant\nMike: full-time developer\nSipho, Lee and Ann")
    assert [(m["name"], m["hours"], m["builds"], m["ai"]) for m in t] == [
        ("Shaun", 20.0, True, False), ("Thandi", 40.0, True, False), ("Jane", None, False, False),
        ("Claude (Anthropic)", None, False, True), ("Mike", 40.0, True, False),
        ("Sipho", None, True, False), ("Lee", None, True, False), ("Ann", None, True, False)]
    assert brief.team("Ann: dev for 3 apps")[0]["hours"] is None      # a number in the role is not hours
    assert brief.team("Bob: developer: 500")[0]["hours"] == 60.0       # capped


def test_timeline_from_sizes_and_hours_is_dated_and_the_same_every_time():
    b = {"mvp_features": "A (L)\nB (L)\nC (M)\nD (S)", "team": "Thandi: developer: 40", "start_date": "2027-01-04"}
    t = brief.timeline(b, date(2026, 12, 8))
    assert t == brief.timeline(b, date(2026, 12, 8))
    assert t["must_days"] == 32 and t["capacity"] == pytest.approx(3.5)        # 40 h / 8 × 0.7
    assert [(r["phase"], r["weeks"]) for r in t["rows"]] == [
        ("0. Agree the brief", 1), ("1. Design", 1), ("2. Foundation", 1), ("3. Build the must-haves", 10),
        ("4. Harden and verify", 3), ("Contingency", 3), ("5. Launch", 1), ("6. Settle in", 2)]
    assert t["rows"][0]["start"] == MONDAY and t["rows"][0]["end"] == date(2027, 1, 8)      # Monday to Friday
    assert t["launch"] == date(2027, 5, 21)
    for prev, nxt in zip(t["rows"], t["rows"][1:]):
        assert nxt["start"] == prev["end"] + timedelta(days=3)
    assert sum(len(s["work"]) for s in t["sprints"]) >= 4 and t["sprints"][-1]["work"][-1] == "D"
    assert len(t["sprints"]) == 5 and t["sprints"][0]["start"] == t["rows"][3]["start"]


def test_timeline_defaults_and_scrum():
    t = brief.timeline({"mvp_features": "A"}, date(2026, 12, 9))        # a Wednesday
    assert t["start"] == date(2026, 12, 14) and t["builders"] == [] and t["weekly_hours"] == 40
    t = brief.timeline({"mvp_features": "A (XL)\nB (XL)", "team": "Ann: developer: 40", "methodology": "scrum",
                        "sprint_length": "3", "start_date": "2027-01-04"}, MONDAY)
    assert t["build_weeks"] % 3 == 0 and t["sprint_weeks"] == 3
    mobile = brief.timeline({"mvp_features": "A", "project_type": "mobile"}, MONDAY)
    assert [r["weeks"] for r in mobile["rows"]][1:3] == [2, 2] and mobile["rows"][6]["weeks"] == 2
    regulated = brief.timeline({"mvp_features": "A", "data_kinds": ["health"]}, MONDAY)
    assert regulated["rows"][0]["weeks"] == 2


def test_an_ai_assistant_is_not_counted_as_a_developer():
    t = brief.timeline({"mvp_features": "A", "team": "Shaun: developer: 10\nClaude: AI coding assistant"}, MONDAY)
    assert t["weekly_hours"] == 10 and len(t["builders"]) == 1
    t = " ".join(_texts({"team": "Shaun: developer: 10\nClaude: AI coding assistant", "mvp_features": "A"}))
    assert "AI coding assistants are not counted" in t and "One developer" in t


def test_a_late_plan_says_by_how_much_and_what_to_change():
    b = {"mvp_features": "\n".join(f"F{i} (L)" for i in range(10)), "team": "Ann: developer: 20",
         "start_date": "2027-01-04", "target_date": "2027-04", "deadline": "hard", "tradeoff": "scope"}
    late = [a for a in brief.advice(b, date(2026, 12, 8)) if a["key"] == "target_date"]
    assert len(late) == 1 and late[0]["level"] == "must"
    assert "do not fit" in late[0]["text"] and "after the target 2027-04-30" in late[0]["text"]
    assert "developer-days of must-haves to should-have" in late[0]["text"]
    assert "developer hours a week" not in late[0]["text"]            # the trade-off chosen was scope
    soft = [a for a in brief.advice({**b, "deadline": "soft", "tradeoff": ""}, date(2026, 12, 8))
            if a["key"] == "target_date"][0]
    assert soft["level"] == "should" and "developer hours a week" in soft["text"]
    assert "move the target to" in soft["text"]
    fits = {**b, "mvp_features": "A (S)", "target_date": "2027-12-31"}
    assert not [a for a in brief.advice(fits, date(2026, 12, 8)) if a["key"] == "target_date"]
    md = brief.to_markdown(brief.plan(b, "X", "2026-12-08"))
    assert "after the target 2027-04-30" in md and "The must-haves do not fit before the target date" in md


def test_delivery_and_engineering_advice():
    t = " ".join(_texts({"deadline": "hard", "tradeoff": "date"}, "must"))
    assert "The date is fixed, but moving the date is what gives first" in t
    t = " ".join(_texts({"testing": ["manual"], "code_review": "large_only", "branching": "gitflow",
                         "releases": "continuous", "start_date": "2027-06-01", "target_date": "2027-05-01",
                         "mvp_features": "A (L)\nB (L)", "should_features": "C (S)"}))
    for phrase in ("Manual testing only", "Only larger changes are reviewed", "GitFlow", "Building starts after",
                   "Must-haves are 89% of the listed work"):
        assert phrase in t
    assert "is not a date the plan can use" in " ".join(_texts({"target_date": "next May"}))
    assert any("confidential company information and uses AI" in x
               for x in _texts({"data_kinds": ["confidential"], "uses_ai": "yes"}))


def test_plan_has_the_timeline_standards_and_architecture_for_the_kind_of_software():
    b = {**FULL, "project_type": "mobile", "stack": "Flutter, Python + FastAPI", "methodology": "scrum",
         "sprint_length": "2", "mvp_features": "Submit a claim (M)\nTrack it (S)", "should_features": "Chat (L)",
         "risks": "The insurer's API may be late", "dependencies": "Access to the policy system (IT)"}
    md = brief.to_markdown(brief.plan(b, "Claims", "2026-12-08"))
    for phrase in ("| 3. Build the must-haves |", "Sprint plan (2-week sprints)", "focus factor of 0.7",
                   "App Store and Google Play", "OWASP MASVS", "Dart/Flutter: dart analyze",
                   "Python: a supported version",
                   "| The insurer's API may be late |", "Dependency: Access to the policy system (IT)",
                   "| Thandi | developer | 40 | Yes |", "| Jane | product owner | (not given) | No |",
                   "Definition of Done", "Journey works end to end: Customer submits a claim with photos",
                   "Should-have: Chat", "App-store listings", "Sprints of 2 weeks"):
        assert phrase in md, phrase
    assert "Calendar weeks: leave and public holidays are not subtracted." in md
    blank = brief.to_markdown(brief.plan({"project_type": "api"}, "API", "2026-12-08"))
    assert "Recommended: Python (current supported version) with FastAPI" in blank and "OpenAPI" in blank
    assert "(list the must-have features to work it out)" in blank


def test_a_brief_saved_with_the_old_questions_still_gives_a_sensible_plan(web):
    """A brief saved before this version (keys that no longer exist, a team line with no roles or hours, roles not
    understood) still loads, saves and gives a plan with a timeline."""
    app, c = web
    pid = _create(c, "Test Project", "new")
    old = {"summary": "A code review tool", "team": "Shaun and Claude from Anthropic", "data_kinds": ["none"],
           "uses_ai": "yes", "target_date": "2027-05-01", "roles": "I don't understand this part",
           "mvp_features": "Upload code\nRun the review\nShow the report", "launch": "an old question", "ai_users": []}
    app.state.store.save_brief(pid, old, "shaun")
    page = c.get(f"/projects/{pid}").text
    assert "Planned launch" in page and "Write one line per kind of person who signs in" in page
    md = c.get(f"/projects/{pid}/plan.md").text
    assert "| Claude from Anthropic |" in md and "No (AI assistant)" in md and "| 3. Build the must-haves |" in md
    assert "Add the hours a week each person spends building" in md
    shown = [q for q in brief.QUESTIONS if f'name="_q" value="{q}"' in page]
    assert _save_brief(c, pid, {"_q": shown, **{k: v for k, v in old.items() if k in shown}}).status_code == 303
    assert app.state.store.brief(pid)["roles"] == "I don't understand this part"


def test_continuous_flow_lays_the_work_out_week_by_week():
    b = {"mvp_features": "A (M)\nB (S)", "team": "Ann: developer: 40", "methodology": "kanban"}
    t = brief.timeline(b, MONDAY)
    assert not t["uses_sprints"] and t["sprint_weeks"] == 1 and t["build_weeks"] == 3 and len(t["sprints"]) == 3
    md = brief.to_markdown(brief.plan(b, "X", "2027-01-04"))
    assert "Order of work, week by week" in md and "Sprint plan" not in md and "Continuous flow" in md
    sprints = brief.timeline({**b, "methodology": ""}, MONDAY)
    assert sprints["uses_sprints"] and sprints["build_weeks"] == 4 and len(sprints["sprints"]) == 2
    last_sprint_end = sprints["sprints"][-1]["end"]
    assert last_sprint_end == sprints["rows"][3]["end"]          # the sprints fill the build phase exactly


def test_a_brief_with_wrong_types_or_old_keys_never_breaks():
    odd = {"team": ["Ann"], "user_groups": "staff", "uses_ai": True, "gone": "x", "sprint_length": "9",
           "methodology": "scrum", "mvp_features": "A"}
    assert brief.normalise(odd)["team"] == "" and brief.normalise(odd)["user_groups"] == []
    assert set(brief.normalise(odd)) == set(brief.QUESTIONS) and brief.normalise("nonsense")["summary"] == ""
    brief.advice(odd)
    brief.progress(odd)
    assert brief.timeline(odd, MONDAY)["sprint_weeks"] == 2
    assert "Product and development plan" in brief.to_markdown(brief.plan(odd, "X", "2027-01-04"))


def test_plan_sentences_and_unsure_roles():
    md = brief.to_markdown(brief.plan({"roles": "I don't understand this part", "uses_ai": "yes"}, "X", "2027-01-04"))
    assert "- The business owner decides priorities" in md and "- [ ] The business owner signs off" in md
    assert "| I don't understand this part |" not in md and "(not answered yet: one line per type of user" in md
    adv = " ".join(_texts({"roles": "I don't understand this part", "user_groups": ["staff", "customers"]}))
    assert "Write one line per kind of person" in adv and "Nobody manages users" not in adv
    assert "Only must-have features are listed" in brief.to_markdown(brief.plan({"mvp_features": "A"}, "X", "2027-01-04"))
