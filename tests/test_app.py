"""The web app and the installed app: security, and full reviews through both."""

import io
import secrets
import re
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from code_reviewer.app import intake
from code_reviewer.app.server import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_app"
# Test credentials are generated at run time, so no password is ever written in this file.
ADMIN_PW, VIEWER_PW, WRONG_PW = (secrets.token_urlsafe(16) for _ in range(3))


def _zip_of(folder: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for p in folder.rglob("*"):
            if p.is_file():
                z.write(p, Path("project") / p.relative_to(folder))
    return buf.getvalue()


def _csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def _wait(app):
    app.state.worker.q.join()


@pytest.fixture
def web(tmp_path):
    app = create_app("web", tmp_path)
    app.state.users.add("shaun", ADMIN_PW, admin=True)
    app.state.users.add("viewer", VIEWER_PW)
    return app, TestClient(app)


def _login(client, user="shaun", pw=None):
    pw = pw or ADMIN_PW
    return client.post("/login", data={"username": user, "password": pw}, follow_redirects=False)


# --- web app: access ----------------------------------------------------------------------------------------

def test_web_requires_login(web):
    _, c = web
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert c.get("/runs/20260101-000000-abcdef/summary", follow_redirects=False).status_code == 303


def test_one_message_for_every_login_failure_and_limits(web):
    _, c = web
    bad_user = c.post("/login", data={"username": "nobody", "password": WRONG_PW}).text
    bad_pw = c.post("/login", data={"username": "shaun", "password": WRONG_PW}).text
    assert "Incorrect username or password." in bad_user and "Incorrect username or password." in bad_pw
    for _ in range(4):
        c.post("/login", data={"username": "shaun", "password": WRONG_PW})
    blocked = c.post("/login", data={"username": "shaun", "password": ADMIN_PW}).text
    assert "Too many attempts" in blocked


def test_session_cookie_is_protected(web):
    _, c = web
    cookie = _login(c).headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_forms_need_the_csrf_token(web):
    _, c = web
    _login(c)
    assert c.post("/projects", data={"name": "X", "csrf": "forged"}).status_code == 403


def test_security_headers(web):
    _, c = web
    h = c.get("/login").headers
    assert "default-src 'self'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"


def test_only_admins_change_settings(web):
    _, c = web
    _login(c, "viewer", VIEWER_PW)
    csrf = _csrf(c.get("/settings").text)
    assert c.post("/settings", data={"csrf": csrf, "base_url": "", "model": "m"}).status_code == 403


# --- web app: reviews ---------------------------------------------------------------------------------------

def test_review_without_a_zip_shows_the_message_on_the_project_page(web):
    app, c = web
    _login(c)
    r = c.post("/projects", data={"name": "No Zip", "csrf": _csrf(c.get("/").text), "kind": "existing"}, follow_redirects=False)
    pid = r.headers["location"].split("/")[2].split("?")[0]
    r = c.post(f"/projects/{pid}/review", data={"csrf": _csrf(c.get(f"/projects/{pid}").text), "source": "zip"})
    assert r.status_code == 400 and "Choose a zip file." in r.text and "Review the code" in r.text
    assert not r.text.lstrip().startswith("{")


def test_full_review_through_the_web_app(web, tmp_path):
    app, c = web
    _login(c)
    csrf = _csrf(c.get("/").text)
    r = c.post("/projects", data={"name": "Demo App", "csrf": csrf, "kind": "existing"}, follow_redirects=False)
    pid = r.headers["location"].split("/")[2].split("?")[0]
    page = c.get(f"/projects/{pid}").text
    r = c.post(f"/projects/{pid}/review", data={"csrf": _csrf(page), "source": "zip"},
               files={"upload": ("demo.zip", _zip_of(FIXTURE), "application/zip")}, follow_redirects=False)
    rid = r.headers["location"].split("/")[2]
    _wait(app)
    status = c.get(f"/runs/{rid}/status").json()
    assert status["state"] == "done" and status["outcome"]["passed"] is False
    assert status["outcome"]["counts"]["BLOCKER"] > 0
    summary = c.get(f"/runs/{rid}/summary").text
    assert "## The result" not in summary and "The result" in summary and "<pre" not in summary.split("The result")[0]
    assert "Example of the fix" in c.get(f"/runs/{rid}/technical").text
    assert c.get(f"/runs/{rid}/json?download=1").headers["content-disposition"].startswith("attachment")
    page = c.get(f"/runs/{rid}").text
    assert "Blocked" in page and "critical issue(s) must be fixed" in page and "What they are:" in page
    assert "FAILED" not in page and "PASSED" not in page
    # the uploaded code is gone once the review ends
    assert not list(Path("/tmp").glob("cr-app-*/src/project/app.py"))
    log = (tmp_path / "audit.log").read_text()
    assert '"action": "login"' in log and '"action": "review-started"' in log


def test_profile_form_saves_and_round_trips(web):
    _, c = web
    _login(c)
    r = c.post("/projects", data={"name": "Form Test", "csrf": _csrf(c.get("/").text), "kind": "existing"}, follow_redirects=False)
    pid = r.headers["location"].split("/")[2].split("?")[0]
    csrf = _csrf(c.get(f"/projects/{pid}").text)
    c.post(f"/projects/{pid}/profile-form", data={
        "csrf": csrf, "owner": "Shaun", "stage": "new", "exposure": "public", "users_staff": "on",
        "users_customers": "on", "personal": "on", "regions": "ZA, EU", "uses_ai": "on",
        "providers": "Anthropic", "models": "claude-opus-5-5", "services": "Anthropic, Atlassian",
        "routes": "/billing"})
    page = c.get(f"/projects/{pid}").text
    assert 'value="Shaun"' in page and 'value="/billing"' in page and re.search(r'value="public" selected', page)
    # The stage is chosen when the project is created, not on the profile: a stage sent with the form is ignored.
    assert 'name="stage"' not in page and "existing project ·" in page
    assert "stage: existing" in c.get(f"/projects/{pid}").text


def test_report_names_are_whitelisted(web):
    _, c = web
    _login(c)
    assert c.get("/runs/20260101-000000-abcdef/..%2F..%2Fusers.json").status_code == 404
    assert c.get("/runs/../../users.json").status_code == 404


def test_web_app_rejects_folders_and_internal_links(web):
    _, c = web
    _login(c)
    r = c.post("/projects", data={"name": "P", "csrf": _csrf(c.get("/").text), "kind": "existing"}, follow_redirects=False)
    pid = r.headers["location"].split("/")[2].split("?")[0]
    csrf = _csrf(c.get(f"/projects/{pid}").text)
    assert c.post(f"/projects/{pid}/review", data={"csrf": csrf, "source": "folder", "folder": "/etc"}).status_code == 400
    with_credentials = "https://" + "user" + ":" + WRONG_PW + "@github.com/x/y"
    for url in ("http://github.com/x/y", "https://10.0.0.5/repo", with_credentials, "file:///etc"):
        assert c.post(f"/projects/{pid}/review", data={"csrf": csrf, "source": "git", "repo_url": url}).status_code == 400


# --- zip safety ---------------------------------------------------------------------------------------------

def _evil_zip(tmp_path, name, data=b"x"):
    p = tmp_path / "evil.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(name, data)
    return p


@pytest.mark.parametrize("name", ["../escape.txt", "/abs/path.txt", "a/../../escape.txt", "C:/windows/x.txt"])
def test_zip_slip_is_rejected(tmp_path, name):
    with pytest.raises(intake.IntakeError):
        intake.extract_zip(_evil_zip(tmp_path, name), tmp_path / "out")
    assert not (tmp_path / "escape.txt").exists()


def test_zip_links_are_skipped_never_followed(tmp_path):
    """Real repositories contain links (GitHub zips include them). They are skipped and listed, not followed."""
    p = tmp_path / "link.zip"
    with zipfile.ZipFile(p, "w") as z:
        info = zipfile.ZipInfo("proj/link")
        info.external_attr = (0o120777 << 16)
        z.writestr(info, "/etc/passwd")
        z.writestr("proj/app.py", "print(1)\n")
    skipped = []
    root = intake.extract_zip(p, tmp_path / "out", skipped)
    assert skipped == ["proj/link"]
    assert (root / "app.py").exists() and not (root / "link").exists() and not (root / "link").is_symlink()


def test_zip_bombs_are_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(intake, "MAX_TOTAL_BYTES", 1_000_000)
    p = tmp_path / "bomb.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("big.txt", b"0" * 5_000_000)
    with pytest.raises(intake.IntakeError):
        intake.extract_zip(p, tmp_path / "out")


def test_not_a_zip(tmp_path):
    p = tmp_path / "x.zip"
    p.write_bytes(b"not a zip")
    with pytest.raises(intake.IntakeError):
        intake.extract_zip(p, tmp_path / "out")


# --- installed app ------------------------------------------------------------------------------------------

def test_installed_app_only_answers_its_own_window(tmp_path):
    app = create_app("desktop", tmp_path, launch_token="secret-token")
    c = TestClient(app, base_url="http://127.0.0.1")
    assert c.get("/").status_code == 403                               # no launch cookie
    assert c.get("/launch?t=wrong", follow_redirects=False).status_code == 403
    assert TestClient(app, base_url="http://evil.example").get("/launch?t=secret-token").status_code == 403
    r = c.get("/launch?t=secret-token", follow_redirects=False)
    assert r.status_code == 303 and "httponly" in r.headers["set-cookie"].lower()
    assert c.get("/").status_code == 200


def test_full_review_of_a_folder_in_the_installed_app(tmp_path):
    app = create_app("desktop", tmp_path / "data", launch_token="t0k")
    c = TestClient(app, base_url="http://127.0.0.1")
    c.get("/launch?t=t0k")
    r = c.post("/projects", data={"name": "Local", "csrf": _csrf(c.get("/").text), "kind": "existing"}, follow_redirects=False)
    pid = r.headers["location"].split("/")[2].split("?")[0]
    csrf = _csrf(c.get(f"/projects/{pid}").text)
    r = c.post(f"/projects/{pid}/review", data={"csrf": csrf, "source": "folder", "folder": str(FIXTURE)},
               follow_redirects=False)
    rid = r.headers["location"].split("/")[2]
    _wait(app)
    st = c.get(f"/runs/{rid}/status").json()
    assert st["state"] == "done" and st["outcome"]["counts"]["BLOCKER"] > 0
    assert FIXTURE.joinpath("app.py").exists()  # a folder review never touches the folder


# --- managing projects, time, private repositories --------------------------------------------------------

def _new_project(c, name="Delete Me"):
    r = c.post("/projects", data={"name": name, "csrf": _csrf(c.get("/").text), "kind": "existing"}, follow_redirects=False)
    return r.headers["location"].split("/")[2].split("?")[0]


def test_admin_deletes_a_project_and_its_reviews(web):
    app, c = web
    _login(c)
    pid = _new_project(c)
    rid = app.state.store.new_run(pid, "x.zip", "shaun")
    app.state.store.update_run(rid, state="error", error="test")
    page = c.get(f"/projects/{pid}").text
    assert f'href="/projects/{pid}/delete"' in page and f'href="/projects/{pid}/delete"' in c.get("/").text
    confirm = c.get(f"/projects/{pid}/delete").text
    assert "Type the project name" in confirm and "Cancel" in confirm
    csrf = _csrf(confirm)
    assert c.post(f"/projects/{pid}/delete", data={"csrf": csrf, "confirm_name": "wrong"}).status_code == 400
    r = c.post(f"/projects/{pid}/delete", data={"csrf": csrf, "confirm_name": "Delete Me"}, follow_redirects=False)
    assert r.status_code == 303
    assert c.get(f"/projects/{pid}").status_code == 404 and c.get(f"/runs/{rid}").status_code == 404
    assert "Deleted the project" in c.get(r.headers["location"]).text


def test_viewers_cannot_delete(web):
    app, c = web
    _login(c, "viewer", VIEWER_PW)
    pid = _new_project(c, "Keep Me")
    page = c.get(f"/projects/{pid}").text
    assert "/delete" not in page and "/delete" not in c.get("/").text
    assert c.get(f"/projects/{pid}/delete").status_code == 403
    assert c.post(f"/projects/{pid}/delete", data={"csrf": _csrf(page), "confirm_name": "Keep Me"}).status_code == 403


def test_a_single_review_can_be_deleted(web):
    app, c = web
    _login(c)
    pid = _new_project(c, "Runs")
    rid = app.state.store.new_run(pid, "x.zip", "shaun")
    app.state.store.update_run(rid, state="error", error="could not run")
    page = c.get(f"/runs/{rid}").text
    assert f'href="/runs/{rid}/delete"' in page and f'href="/runs/{rid}/delete"' in c.get(f"/projects/{pid}").text
    confirm = c.get(f"/runs/{rid}/delete").text
    assert "Delete this review?" in confirm
    assert c.post(f"/runs/{rid}/delete", data={"csrf": _csrf(confirm)}, follow_redirects=False).status_code == 303
    assert c.get(f"/runs/{rid}").status_code == 404 and c.get(f"/projects/{pid}").status_code == 200


def test_times_are_shown_in_south_african_time(web):
    from code_reviewer import timefmt
    assert timefmt.local("2026-11-26 10:53 UTC") == "2026-11-26 12:53 SAST"   # older records convert
    assert timefmt.stamp().endswith("SAST")
    app, c = web
    _login(c)
    _new_project(c, "Clock")
    assert "SAST" in c.get("/").text and " UTC" not in c.get("/").text


def test_reviews_list_project_names_and_update_last_change(web):
    app, c = web
    _login(c)
    pid = _new_project(c, "Nice Name")
    app.state.store.new_run(pid, "x.zip", "shaun")
    home = c.get("/").text
    assert "<td>Nice Name</td>" in home


def test_profile_form_saves_the_new_settings_and_starts_closed(web):
    _, c = web
    _login(c)
    pid = _new_project(c, "Settings")
    page = c.get(f"/projects/{pid}?new=1").text
    assert '<details class="section" id="profile" open>' in page          # a new project opens the profile once
    c.post(f"/projects/{pid}/profile-form", data={
        "csrf": _csrf(page), "owner": "Shaun", "description": "Agent platform", "stage": "existing",
        "exposure": "internal", "users_staff": "on", "regions": "ZA", "gate": "strict", "test_code": "strict",
        "skip": "vendor", "notes": "uses DeepSeek on purpose"})
    page = c.get(f"/projects/{pid}").text
    assert '<details class="section" id="profile" >' in page   # closed by default, even with profile notes
    assert 'value="Agent platform"' in page and 'value="vendor"' in page and 'value="uses DeepSeek on purpose"' in page
    assert re.search(r'value="strict" selected>Strict: fail', page)


def test_private_repository_token_stays_out_of_the_command_line(monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append((cmd, kw.get("env", {})))
        raise intake.subprocess.CalledProcessError(128, cmd, stderr="fatal: Authentication failed for repo")
    monkeypatch.setattr(intake.subprocess, "run", fake_run)
    token = "tok_" + secrets.token_hex(8)
    with pytest.raises(intake.IntakeError) as exc:
        intake.clone_repo("https://github.com/acme/private", None, Path("/tmp/x"), token)
    cmd, env = calls[0]
    assert token not in " ".join(cmd) and token not in str(exc.value)
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraHeader"
    assert "refused" in str(exc.value)
    with pytest.raises(intake.IntakeError) as exc2:
        intake.clone_repo("https://github.com/acme/private", None, Path("/tmp/x"))
    assert "access token" in str(exc2.value) and "Settings" in str(exc2.value)


def test_web_app_reads_repository_tokens_from_the_environment(monkeypatch):
    from code_reviewer.app.security import GitTokens
    monkeypatch.setenv("CODE_REVIEWER_GITHUB_TOKEN", "abc")
    t = GitTokens("web")
    assert t.get("github.com") == "abc" and t.get("bitbucket.org") is None and t.get("evil.example") is None
    monkeypatch.setenv("CODE_REVIEWER_GITHUB_TOKEN", "YOUR_TOKEN")   # copied from the instructions
    assert t.get("github.com") is None and t.status()["github.com"] == "placeholder"


def test_gdpr_and_pci_rows_only_when_switched_on(tmp_path):
    from code_reviewer import report
    from code_reviewer.models import Review, Severity
    plain = report.markdown(Review("t", "x", "now", []), Severity.HIGH, None, [])
    assert "GDPR Art 32" not in plain and "PCI DSS" not in plain
    on = report.markdown(Review("t", "x", "now", [], profile_effects=["EU users: GDPR ...", "Card payments: ..."]),
                         Severity.HIGH, None, [])
    assert "GDPR Art 32" in on and "PCI DSS" in on


def test_windows_zips_keep_their_folders(tmp_path):
    """Windows' Compress-Archive stores "tests\\fixtures\\app.py". Those must unpack as folders, or skip lists and
    test-code rules stop matching (this made a clean project look full of critical issues)."""
    p = tmp_path / "win.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("project\\tests\\fixtures\\app.py", "print(1)\n")
        z.writestr("project\\.code-reviewer-exclude", "tests/fixtures/\n")
    root = intake.extract_zip(p, tmp_path / "out")
    assert (root / "tests" / "fixtures" / "app.py").is_file()
    assert not any("\\" in q.name for q in (tmp_path / "out").rglob("*"))
    with pytest.raises(intake.IntakeError):        # traversal written with backslashes is still refused
        intake.extract_zip(_evil_zip(tmp_path, "..\\escape.txt"), tmp_path / "out2")


# --- 0.9.0: kept code, re-runs, private repository tokens, wrong-project warning ---------------------------

def _project(c, name):
    csrf = _csrf(c.get("/").text)
    r = c.post("/projects", data={"name": name, "csrf": csrf, "kind": "existing"}, follow_redirects=False)
    return r.headers["location"].split("/")[2].split("?")[0]


def test_code_is_kept_encrypted_for_an_hour_and_can_be_run_again(web, tmp_path):
    app, c = web
    _login(c)
    pid = _project(c, "Demo App")
    page = c.get(f"/projects/{pid}").text
    raw = _zip_of(FIXTURE)
    r = c.post(f"/projects/{pid}/review", data={"csrf": _csrf(page), "source": "zip"},
               files={"upload": ("demo.zip", raw, "application/zip")}, follow_redirects=False)
    rid = r.headers["location"].split("/")[2]
    _wait(app)
    held_dirs = list((tmp_path / "held").iterdir())
    assert len(held_dirs) == 1
    enc = (held_dirs[0] / "code.enc").read_bytes()
    assert b"app.py" not in enc and raw[:200] not in enc          # kept encrypted, never readable as a zip
    run_page = c.get(f"/runs/{rid}").text
    assert "Run the review again" in run_page and "deleted automatically" in run_page
    hid = held_dirs[0].name
    r = c.post(f"/held/{hid}/start", data={"csrf": _csrf(run_page)}, follow_redirects=False)
    rid2 = r.headers["location"].split("/")[2]
    _wait(app)
    assert rid2 != rid and c.get(f"/runs/{rid2}/status").json()["state"] == "done"
    assert "**Code reviewed:** demo.zip" in c.get(f"/runs/{rid2}/technical.md").text
    # deleted on request, and a re-run then explains why it can't
    c.post(f"/held/{hid}/delete", data={"csrf": _csrf(run_page)})
    assert not (tmp_path / "held" / hid).exists()
    assert c.post(f"/held/{hid}/start", data={"csrf": _csrf(run_page)}).status_code == 410


def test_kept_code_expires_and_is_wiped_at_restart(tmp_path, monkeypatch):
    from code_reviewer.app import held as held_mod
    h = held_mod.Held(tmp_path)
    z = tmp_path / "a.zip"
    z.write_bytes(_zip_of(FIXTURE))
    hid = h.keep("p", "zip", "a.zip", zip_path=z, token=None)
    out = h.open_zip(hid, tmp_path / "back.zip")
    assert out.read_bytes() == z.read_bytes()                      # decrypts exactly
    hid2 = h.keep("p", "git", "https://github.com/o/r", value="https://github.com/o/r", token="tok-in-memory")
    assert h.token(hid2) == "tok-in-memory"
    assert b"tok-in-memory" not in b"".join(f.read_bytes() for f in (tmp_path / "held").rglob("*") if f.is_file())
    h.now = lambda: 10**12                                         # an hour (and more) later
    assert h.get(hid) is None and h.token(hid2) is None and not (tmp_path / "held" / hid).exists()
    h.now = held_mod.time.time
    h.keep("p", "zip", "a.zip", zip_path=z)
    held_mod.Held(tmp_path)                                        # restart: the old key is gone, so wipe
    assert not list((tmp_path / "held").iterdir())


@pytest.mark.parametrize("a,b,same", [("code-reviewer-tool-main (1).zip", "code-reviewer-tool-main.zip", True),
                                      ("My-deepseek-harness-main.zip", "code-reviewer-tool-main.zip", False),
                                      ("https://github.com/o/atlas", "atlas-master.zip", True)])
def test_code_names_compare_downloads_of_the_same_code(a, b, same):
    from code_reviewer.app.held import code_name
    assert (code_name(a) == code_name(b)) is same


def test_other_projects_code_needs_confirming(web):
    app, c = web
    _login(c)
    pid = _project(c, "Code Reviewer")
    page = c.get(f"/projects/{pid}").text
    c.post(f"/projects/{pid}/review", data={"csrf": _csrf(page), "source": "zip"},
           files={"upload": ("code-reviewer-tool-main.zip", _zip_of(FIXTURE), "application/zip")})
    _wait(app)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("My-deepseek-harness-main/app.py", "print('hi')\n")
    r = c.post(f"/projects/{pid}/review", data={"csrf": _csrf(page), "source": "zip"},
               files={"upload": ("My-deepseek-harness-main.zip", buf.getvalue(), "application/zip")},
               follow_redirects=False)
    assert r.status_code == 200 and "Is this the right project?" in r.text and "My-deepseek-harness-main.zip" in r.text
    assert len(app.state.store.runs(pid)) == 1                     # nothing started until confirmed
    hid = re.search(r"/held/([a-f0-9]{24})/start", r.text).group(1)
    r = c.post(f"/held/{hid}/start", data={"csrf": _csrf(page)}, follow_redirects=False)
    assert r.status_code == 303
    _wait(app)
    assert len(app.state.store.runs(pid)) == 2
    # a fresh download of the same code is not questioned
    r = c.post(f"/projects/{pid}/review", data={"csrf": _csrf(page), "source": "zip"},
               files={"upload": ("code-reviewer-tool-main (1).zip", _zip_of(FIXTURE), "application/zip")},
               follow_redirects=False)
    assert r.status_code == 303
    _wait(app)


def test_token_field_with_help_only_on_safe_connections(tmp_path):
    app = create_app("web", tmp_path)
    app.state.users.add("shaun", ADMIN_PW, admin=True)
    local = TestClient(app, base_url="http://localhost")
    _login(local)
    pid = _project(local, "Private")
    page = local.get(f"/projects/{pid}").text
    assert 'name="access_token"' in page and "How to get a read-only access token" in page
    assert "Contents: Read-only" in page and "Repositories: Read" in page
    remote = TestClient(app, base_url="http://192.168.1.20")
    _login(remote)
    page = remote.get(f"/projects/{pid}").text
    assert 'name="access_token"' not in page and "switched off on this connection" in page
    r = remote.post(f"/projects/{pid}/review", data={"csrf": _csrf(page), "source": "git",
                    "repo_url": "https://github.com/o/r", "access_token": "ghp_" + "x" * 20})
    assert r.status_code == 400


def test_typed_token_reaches_git_only_in_memory(tmp_path, monkeypatch):
    app = create_app("web", tmp_path)
    app.state.users.add("shaun", ADMIN_PW, admin=True)
    c = TestClient(app, base_url="http://localhost")
    _login(c)
    pid = _project(c, "Private")
    seen = {}
    def fake_clone(url, ref, dest, token=None):
        seen["token"] = token
        raise intake.IntakeError("stop here")
    monkeypatch.setattr(intake, "clone_repo", fake_clone)
    typed = "github_pat_" + secrets.token_hex(12)
    page = c.get(f"/projects/{pid}").text
    c.post(f"/projects/{pid}/review", data={"csrf": _csrf(page), "source": "git",
           "repo_url": "https://github.com/o/r", "access_token": typed})
    _wait(app)
    assert seen["token"] == typed
    on_disk = b"".join(f.read_bytes() for f in tmp_path.rglob("*") if f.is_file())
    assert typed.encode() not in on_disk                           # not in runs, logs, audit or kept code


def test_saved_tokens_need_a_key_outside_the_data_folder(tmp_path, monkeypatch):
    from code_reviewer.app.security import GitTokens
    monkeypatch.delenv("CODE_REVIEWER_SECRET_KEY", raising=False)
    monkeypatch.setenv("CODE_REVIEWER_SECRET_KEY_FILE", str(tmp_path / "missing"))
    t = GitTokens("web", tmp_path)
    assert not t.can_save()
    with pytest.raises(ValueError):
        t.save("github.com", "github_pat_" + "a" * 30)
    monkeypatch.setenv("CODE_REVIEWER_SECRET_KEY", secrets.token_urlsafe(40))
    tok = "github_pat_" + secrets.token_hex(16)
    t.save("github.com", tok)
    assert t.get("github.com") == tok and t.status()["github.com"] == "saved"
    assert tok.encode() not in (tmp_path / "git-tokens.enc").read_bytes()
    monkeypatch.setenv("CODE_REVIEWER_SECRET_KEY", secrets.token_urlsafe(40))   # key changed or file copied away
    assert t.get("github.com") is None
