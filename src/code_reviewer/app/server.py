"""The app: one codebase served two ways.

    code-reviewer-app                     installed app: a window on this PC (desktop.py starts this)
    code-reviewer-web --host 0.0.0.0      web app on a server, with logins
    code-reviewer-web add-user NAME       create a web app user (asks for the password)

Both call the same engine as the `code-reviewer` command.
"""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from jinja2 import Environment, PackageLoader, select_autoescape

from .. import __version__, brief as brief_mod, profile as profile_mod, timefmt
from . import intake
from .held import HOLD_SECONDS, Held, code_name
from .jobs import Job, Worker, validate_profile_text
from .security import AISettings, Audit, GitTokens, LoginLimiter, Sessions, Users, csrf_ok, load_or_create_secret
from .store import Store

MAX_UPLOAD = int(os.environ.get("CODE_REVIEWER_MAX_UPLOAD", str(500 * 1024 * 1024)))
REPORT_FILES = {
    "summary": ("review-summary.html", "text/html"), "technical": ("review-technical.html", "text/html"),
    "summary.md": ("review-summary.md", "text/markdown"), "technical.md": ("review-technical.md", "text/markdown"),
    "json": ("review.json", "application/json"), "sarif": ("review.sarif", "application/json"),
    "known-issues": ("known-issues-draft.json", "application/json"), "ai-payload": ("ai-payload.txt", "text/plain"),
}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


KINDS = {"existing": "Existing project", "new": "New project"}


def default_profile_text(name: str, stage: str = "existing") -> str:
    return profile_mod.render({
        "name": name, "owner": "", "description": "", "stage": stage, "exposure": "internal",
        "users": "staff", "personal": "y", "special": "n", "children": "n", "financial": "n", "cards": "n",
        "regions": "ZA", "uses_ai": "y", "providers": "", "models": "",
        "ai_review": "n", "services": ""})  # approved lists are the owner's decision, never assumed


PROFILE_LABELS = {
    "owner": "Owner", "description": "What it does", "stage": "Stage", "exposure": "Who can reach it",
    "users": "Who uses it", "personal": "Personal information", "special": "Special personal information",
    "children": "Children's information", "financial": "Financial information", "cards": "Card payments",
    "regions": "Where its users are", "uses_ai": "Uses AI", "providers": "Approved AI providers",
    "models": "Approved AI models", "services": "Approved outside services", "gate": "Strictness",
}


def _norm(v) -> str:
    return ", ".join(x.strip() for x in str(v or "").split(",") if x.strip()).lower()


def _force_stage(text: str, stage: str) -> str:
    """Set the profile file's stage line to the project's kind (or add it)."""
    import re
    if re.search(r"(?m)^stage:", text):
        return re.sub(r"(?m)^stage:.*$", f"stage: {stage}", text)
    return text.rstrip("\n") + f"\nstage: {stage}\n"


def verdict_of(outcome: dict | None) -> dict:
    """The result's wording for a stored review. Reviews saved before 0.8.2 only have passed/counts."""
    from ..report import VERDICTS
    o = outcome or {}
    if o.get("verdict"):
        return o["verdict"]
    if o.get("passed"):
        key = "ready"
    elif any("scanner" in r for r in o.get("reasons", [])):
        key = "incomplete"
    else:
        key = "blocked" if (o.get("counts") or {}).get("BLOCKER") else "attention"
    title, colour = VERDICTS[key]
    return {"key": key, "title": title, "colour": colour, "line": ""}


def create_app(mode: str, data_dir: Path, launch_token: str | None = None, secure_cookies: bool = False) -> FastAPI:
    if mode not in ("desktop", "web"):
        raise ValueError(f"unknown app mode: {mode!r}")
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(data_dir)
    ai = AISettings(data_dir / "ai-settings.json", mode)
    git_tokens = GitTokens(mode, data_dir)
    held = Held(data_dir)
    worker = Worker(store, ai.for_engine, git_tokens.get, held)
    users = Users(data_dir / "users.json")
    audit = Audit(data_dir / "audit.log")
    limiter = LoginLimiter()
    sessions = Sessions(load_or_create_secret(data_dir / ".session-secret"))
    desktop_csrf = secrets.token_urlsafe(16)
    env = Environment(loader=PackageLoader("code_reviewer.app", "templates"), autoescape=select_autoescape())
    env.filters["local"] = timefmt.local   # every time on screen in South African time (or CODE_REVIEWER_TZ)
    env.globals["verdict_of"] = verdict_of
    app = FastAPI(title="Code Reviewer", docs_url=None, redoc_url=None, openapi_url=None)

    # --- who is asking ----------------------------------------------------------------------------------
    def current(request: Request) -> dict | None:
        if mode == "desktop":
            return {"u": "you", "a": True, "c": desktop_csrf}
        return sessions.read(request.cookies.get("cr_session"))

    def ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    def token_safe(request: Request) -> bool:
        """A token may only be typed in over a connection nobody else can read: this PC, or HTTPS."""
        host = (request.url.hostname or "").lower()
        return mode == "desktop" or host in ("localhost", "127.0.0.1", "::1") or request.url.scheme == "https" \
            or secure_cookies

    def page(name: str, request: Request, **ctx) -> HTMLResponse:
        user = current(request)
        ctx.setdefault("can_delete", mode == "desktop" or bool((user or {}).get("a")))
        status_code = ctx.pop("status_code", 200)
        html = env.get_template(name).render(mode=mode, user=user, csrf=user["c"] if user else "",
                                             version=__version__, **ctx)
        return HTMLResponse(html, status_code=status_code)

    def need_csrf(request: Request, token: str | None) -> dict:
        user = current(request)
        if not csrf_ok(user, token):
            raise HTTPException(403, "Form expired. Go back, reload the page and try again.")
        return user

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if mode == "desktop":
            host = (request.headers.get("host") or "").split(":")[0]
            if host not in ("127.0.0.1", "localhost"):
                return Response("Forbidden", status_code=403)
            if request.url.path == "/launch" and launch_token and \
                    secrets.compare_digest(request.query_params.get("t", ""), launch_token):
                resp = RedirectResponse("/", status_code=303)
                resp.set_cookie("cr_launch", launch_token, httponly=True, samesite="strict")
                return resp
            if launch_token and not secrets.compare_digest(request.cookies.get("cr_launch", ""), launch_token):
                return Response("Open Code Reviewer from its own window.", status_code=403)
        elif request.url.path not in ("/login", "/healthz") and not current(request):
            return RedirectResponse("/login", status_code=303)
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_UPLOAD:
            return Response("Upload too large.", status_code=413)
        resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        return resp

    # --- login (web app) --------------------------------------------------------------------------------
    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        if mode == "desktop":
            return RedirectResponse("/", status_code=303)
        return page("login.html", request, error=None, no_users=not users.any())

    @app.post("/login")
    def login(request: Request, username: str = Form(...), password: str = Form(...)):
        if mode == "desktop":
            return RedirectResponse("/", status_code=303)
        if limiter.blocked(username, ip(request)):
            audit.log(username, "login-blocked", ip=ip(request))
            return page("login.html", request, error="Too many attempts. Try again in 15 minutes.", no_users=False)
        user = users.verify(username, password)
        if not user:
            limiter.failed(username, ip(request))
            audit.log(username, "login-failed", ip=ip(request))
            return page("login.html", request, error="Incorrect username or password.", no_users=False)
        audit.log(user["name"], "login", ip=ip(request))
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie("cr_session", sessions.issue(user), httponly=True, samesite="strict",
                        secure=secure_cookies, max_age=8 * 3600)
        return resp

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form(...)):
        user = need_csrf(request, csrf)
        audit.log(user["u"], "logout", ip=ip(request))
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie("cr_session")
        return resp

    @app.get("/healthz")
    def health():
        return {"ok": True, "version": __version__}

    # --- projects ---------------------------------------------------------------------------------------
    def home_page(request: Request, error: str = "", name: str = "", status_code: int = 200):
        projects = store.projects()
        return page("home.html", request, projects=projects, runs=store.runs(limit=10), kinds=KINDS,
                    names={p["id"]: p["name"] for p in projects}, deleted=request.query_params.get("deleted", ""),
                    error=error, typed_name=name, status_code=status_code)

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        return home_page(request)

    @app.post("/projects")
    def create_project(request: Request, name: str = Form(...), csrf: str = Form(...), kind: str = Form("")):
        user = need_csrf(request, csrf)
        name = name.strip()[:80]
        if not name:
            return home_page(request, "A project needs a name.", status_code=400)
        if kind not in KINDS:   # asked every time: the two kinds of project start on different pages
            return home_page(request, "Choose whether this is a new or an existing project.", name, status_code=400)
        pid = store.create_project(name, default_profile_text(name, kind), user["u"], kind=kind)
        audit.log(user["u"], "project-created", f"{pid} ({kind})", ip(request))
        return RedirectResponse(f"/projects/{pid}?new=1", status_code=303)

    def answers_of(text: str) -> dict:
        from .jobs import profile_from_text
        try:
            return profile_mod.to_answers(profile_from_text(text))
        except Exception:
            return profile_mod.to_answers(profile_mod.Profile())

    @app.get("/projects/{pid}", response_class=HTMLResponse)
    def project(request: Request, pid: str, new: int = 0, saved: int = 0):
        try:
            proj = store.project(pid)
        except KeyError:
            raise HTTPException(404, "No such project.")
        return project_page(request, proj, store.profile_text(pid), new=new, saved=saved)

    def project_page(request: Request, proj: dict, text: str, new: int = 0, saved: int = 0, error: str = "",
                     status_code: int = 200):
        q = request.query_params
        ctx = dict(project=proj, profile_text=text, runs=store.runs(proj["id"]), problems=validate_profile_text(text),
                   new=new, saved=saved, a=answers_of(text), git_hosts=sorted(intake.ALLOWED_GIT_HOSTS),
                   names={proj["id"]: proj["name"]}, tokens=git_tokens.status(), token_safe=token_safe(request),
                   kept=held.for_project(proj["id"]), hold_minutes=HOLD_SECONDS // 60, error=error,
                   status_code=status_code, locked=(), labels=PROFILE_LABELS,
                   from_brief=[k for k in q.get("from_brief", "").split(",") if k in brief_mod.PROFILE_KEYS])
        if proj.get("kind") != "new":
            return page("project.html", request, **ctx)
        b = brief_mod.normalise(store.brief(proj["id"]))
        today = timefmt.now().date()
        ctx.update(b=b, sections=brief_mod.SECTIONS, progress=brief_mod.progress(b), advice=brief_mod.advice(b, today),
                   levels=brief_mod.LEVELS, applies=brief_mod.applies, conditions=brief_mod._conditions(b),
                   need_of=brief_mod.need_of, tl=brief_mod.timeline(b, today),
                   brief_meta=store.brief_meta(proj["id"]), brief_saved=q.get("brief_saved") == "1",
                   locked=brief_mod.PROFILE_KEYS, essential=brief_mod.ESSENTIAL, when=brief_mod.WHEN)
        return page("new_project.html", request, **ctx)

    def stage_for(proj: dict, text_or_answers) -> str:
        """The stage follows the kind chosen when the project was created. Projects made before that question
        existed keep the stage their profile already has."""
        if proj.get("kind") in KINDS:
            return proj["kind"]
        cur = text_or_answers if isinstance(text_or_answers, dict) else answers_of(text_or_answers)
        return cur.get("stage", "existing")

    @app.post("/projects/{pid}/brief")
    async def save_brief(request: Request, pid: str):
        form = await request.form()
        user = need_csrf(request, form.get("csrf"))
        try:
            proj = store.project(pid)
        except KeyError:
            raise HTTPException(404, "No such project.")
        if proj.get("kind") != "new":
            raise HTTPException(400, "Only new projects have a project brief.")
        b = brief_mod.from_form(form, store.brief(pid))   # questions not shown keep their earlier answers
        store.save_brief(pid, b, user["u"])
        current = answers_of(store.profile_text(pid))
        current["name"] = proj["name"]
        store.save_profile(pid, profile_mod.render(brief_mod.profile_answers(b, current)))
        p = brief_mod.progress(b)
        audit.log(user["u"], "brief-saved", f"{pid} ({p['done']}/{p['total']} essential answered)", ip(request))
        return RedirectResponse(f"/projects/{pid}?brief_saved=1#advice", status_code=303)

    @app.get("/projects/{pid}/plan", response_class=HTMLResponse)
    def plan_page(request: Request, pid: str):
        proj, b = brief_of(pid)
        return page("plan.html", request, project=proj,
                    blocks=brief_mod.plan(b, proj["name"], timefmt.now().strftime("%Y-%m-%d")))

    @app.get("/projects/{pid}/plan.md")
    def plan_markdown(request: Request, pid: str):
        proj, b = brief_of(pid)
        md = brief_mod.to_markdown(brief_mod.plan(b, proj["name"], timefmt.now().strftime("%Y-%m-%d")))
        user = current(request)
        audit.log(user["u"] if user else "?", "plan-downloaded", pid, ip(request))
        return Response(md, media_type="text/markdown; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{pid}-plan.md"'})

    def brief_of(pid: str) -> tuple[dict, dict]:
        try:
            proj = store.project(pid)
        except KeyError:
            raise HTTPException(404, "No such project.")
        if proj.get("kind") != "new":
            raise HTTPException(404, "Only new projects have a product and development plan.")
        return proj, store.brief(pid)

    @app.post("/projects/{pid}/profile")
    def save_profile(request: Request, pid: str, profile_text: str = Form(...), csrf: str = Form(...)):
        user = need_csrf(request, csrf)
        store.project(pid)
        problems = validate_profile_text(profile_text)
        if any("not valid YAML" in p or "must be a set" in p for p in problems):
            return project_page(request, store.project(pid), profile_text)
        text = profile_text.replace("\r\n", "\n")
        proj = store.project(pid)
        replaced: list[str] = []
        if proj.get("kind") == "new":
            # On a new project the brief owns these settings: re-apply it, and say which edits it replaced.
            mine = answers_of(text)
            merged = brief_mod.profile_answers(store.brief(pid), mine)
            replaced = [k for k in brief_mod.PROFILE_KEYS if _norm(mine.get(k)) != _norm(merged.get(k))]
            if replaced:
                text = profile_mod.render(merged)
        elif proj.get("kind") == "existing":
            text = _force_stage(text, "existing")
        store.save_profile(pid, text)
        audit.log(user["u"], "profile-saved", pid, ip(request))
        return RedirectResponse(f"/projects/{pid}?saved=1" + (f"&from_brief={','.join(replaced)}#profile"
                                                              if replaced else ""), status_code=303)

    @app.post("/projects/{pid}/profile-form")
    async def save_profile_form(request: Request, pid: str):
        form = await request.form()
        user = need_csrf(request, form.get("csrf"))
        proj = store.project(pid)
        f = lambda k, d="": str(form.get(k, d)).strip()[:500]  # noqa: E731
        yn = lambda k: "y" if form.get(k) else "n"  # noqa: E731
        current = answers_of(store.profile_text(pid))
        answers = {
            "name": proj["name"], "owner": f("owner"), "description": f("description"),
            "stage": stage_for(proj, current),
            "exposure": f("exposure", "internal") if f("exposure") in ("internal", "public") else "public",
            "users": ", ".join(u for u in ("staff", "customers", "public", "children") if form.get(f"users_{u}")) or "staff",
            "personal": yn("personal"), "special": yn("special"), "children": yn("children"),
            "financial": yn("financial"), "cards": yn("cards"), "regions": f("regions", "ZA"),
            "uses_ai": yn("uses_ai"), "providers": f("providers"), "models": f("models"), "ai_review": yn("ai_review"),
            "services": f("services"), "routes": f("routes"), "staff_routes": f("staff_routes"), "notes": f("notes"),
            "gate": f("gate", "strict"), "test_code": f("test_code", "relaxed"), "skip": f("skip"),
        }
        if proj.get("kind") == "new":   # these come from the brief and are not on this page's form
            answers = brief_mod.profile_answers(store.brief(pid), {**answers, **{
                k: current[k] for k in brief_mod.PROFILE_KEYS if k in current}})
        store.save_profile(pid, profile_mod.render(answers))
        audit.log(user["u"], "profile-saved", pid, ip(request))
        return RedirectResponse(f"/projects/{pid}?saved=1", status_code=303)

    @app.post("/projects/{pid}/review")
    async def start_review(request: Request, pid: str, csrf: str = Form(...), source: str = Form(...),
                           upload: UploadFile | None = File(None), folder: str = Form(""),
                           repo_url: str = Form(""), repo_ref: str = Form(""), use_ai: str = Form(""),
                           access_token: str = Form("")):
        user = need_csrf(request, csrf)
        proj = store.project(pid)

        def form_error(msg: str):  # shown on the project page, above the form, not as a bare error page
            return project_page(request, proj, store.profile_text(pid), error=msg, status_code=400)
        token = access_token.strip() or None
        if token and not token_safe(request):
            return form_error("Tokens can only be entered over HTTPS or on this computer (localhost).")
        if source == "zip":
            if not upload or not upload.filename:
                return form_error("Choose a zip file.")
            fd, tmp = tempfile.mkstemp(prefix="cr-upload-", suffix=".zip")
            size = 0
            try:
                with os.fdopen(fd, "wb") as out:
                    while chunk := await upload.read(1024 * 1024):
                        size += len(chunk)
                        if size > MAX_UPLOAD:
                            raise HTTPException(413, "Upload too large.")
                        out.write(chunk)
                hid = held.keep(pid, "zip", upload.filename, zip_path=Path(tmp))
            finally:
                os.unlink(tmp)       # only the encrypted copy is kept, for an hour
        elif source == "git":
            try:
                value = intake.check_git_url(repo_url)
            except intake.IntakeError as exc:
                return form_error(str(exc))
            ref = repo_ref.strip() or None
            hid = held.keep(pid, "git", value + (f" (branch {ref})" if ref else ""), value=value, ref=ref, token=token)
        elif source == "folder" and mode == "desktop":
            try:
                value = str(intake.check_folder(folder))
            except intake.IntakeError as exc:
                return form_error(str(exc))
            hid = held.keep(pid, "folder", value, value=value)
        else:
            return form_error("Choose where the code comes from.")
        meta = held.get(hid)
        # Code that doesn't look like what this project reviewed before (e.g. ATLAS uploaded into Code Reviewer)
        # waits for the user to confirm, so a report never carries the wrong project's name by accident.
        before = {r.get("code_name") for r in store.runs(pid, limit=200) if r.get("code_name")}
        if before and meta["code_name"] and meta["code_name"] not in before:
            audit.log(user["u"], "review-mismatch-warning", f"{pid} {meta['code_name']}", ip(request))
            return page("confirm_code.html", request, project=proj, kept=meta, before=sorted(before),
                        use_ai=bool(use_ai))
        return start_from_held(request, user, pid, hid, bool(use_ai))

    def start_from_held(request: Request, user: dict, pid: str, hid: str, use_ai: bool):
        meta = held.get(hid)
        if not meta or meta["pid"] != pid:
            raise HTTPException(410, "The kept code has been deleted (it is kept for one hour). Upload it again.")
        rid = store.new_run(pid, meta["label"], user["u"], code_name=meta["code_name"], held=hid)
        worker.submit(Job(rid, pid, "held", hid, ai=use_ai, label=meta["label"]))
        audit.log(user["u"], "review-started", f"{pid} {rid} {meta['kind']}", ip(request))
        return RedirectResponse(f"/runs/{rid}", status_code=303)

    @app.post("/held/{hid}/start")
    def start_held(request: Request, hid: str, csrf: str = Form(...), use_ai: str = Form("")):
        """Run again from the kept code, or go ahead after the 'this looks like different code' warning."""
        user = need_csrf(request, csrf)
        meta = held.get(hid)
        if not meta:
            raise HTTPException(410, "The kept code has been deleted (it is kept for one hour). Upload it again.")
        return start_from_held(request, user, meta["pid"], hid, bool(use_ai))

    @app.post("/held/{hid}/delete")
    def delete_held(request: Request, hid: str, csrf: str = Form(...)):
        user = need_csrf(request, csrf)
        meta = held.get(hid)
        held.delete(hid)
        audit.log(user["u"], "kept-code-deleted", hid, ip(request))
        return RedirectResponse(f"/projects/{meta['pid']}" if meta else "/", status_code=303)

    # --- reviews ----------------------------------------------------------------------------------------
    @app.get("/runs/{rid}", response_class=HTMLResponse)
    def run_page(request: Request, rid: str):
        try:
            run = store.run(rid)
        except KeyError:
            raise HTTPException(404, "No such review.")
        files = {k: (store.report_dir(rid) / f).exists() for k, (f, _) in REPORT_FILES.items()}
        return page("run.html", request, run=run, project=store.project(run["project"]), files=files,
                    kept=held.get(run.get("held", "")))

    @app.get("/runs/{rid}/status")
    def run_status(rid: str):
        try:
            r = store.run(rid)
        except KeyError:
            raise HTTPException(404)
        return JSONResponse({"state": r["state"], "log": r["log"][-30:], "outcome": r["outcome"]})

    @app.get("/runs/{rid}/{name}")
    def report_file(request: Request, rid: str, name: str, download: int = 0):
        if name == "delete":   # this route is declared first, so it hands the confirmation page over
            return confirm_delete_run(request, rid)
        if name not in REPORT_FILES:
            raise HTTPException(404)
        fname, media = REPORT_FILES[name]
        try:
            path = store.report_dir(rid) / fname
        except KeyError:
            raise HTTPException(404)
        if not path.exists():
            raise HTTPException(404, "That report is not available for this review.")
        user = current(request)
        audit.log(user["u"] if user else "?", "report-viewed", f"{rid} {name}", ip(request))
        return FileResponse(path, media_type=media, filename=fname if download else None,
                            content_disposition_type="attachment" if download else "inline")

    # --- deleting ---------------------------------------------------------------------------------------
    def need_delete_rights(user: dict) -> None:
        if mode == "web" and not user.get("a"):
            raise HTTPException(403, "Only an administrator can delete projects and reviews.")

    @app.get("/projects/{pid}/delete", response_class=HTMLResponse)
    def confirm_delete_project(request: Request, pid: str):
        need_delete_rights(current(request) or {})
        try:
            proj = store.project(pid)
        except KeyError:
            raise HTTPException(404, "No such project.")
        return page("confirm_delete.html", request, kind="project", project=proj,
                    count=len(store.runs(pid, limit=100_000)), back=request.headers.get("referer") or f"/projects/{pid}")

    @app.get("/runs/{rid}/delete", response_class=HTMLResponse)
    def confirm_delete_run(request: Request, rid: str):
        need_delete_rights(current(request) or {})
        try:
            run = store.run(rid)
        except KeyError:
            raise HTTPException(404, "No such review.")
        return page("confirm_delete.html", request, kind="run", run=run, project=store.project(run["project"]),
                    back=request.headers.get("referer") or f"/runs/{rid}")

    @app.post("/projects/{pid}/delete")
    def delete_project(request: Request, pid: str, csrf: str = Form(...), confirm_name: str = Form("")):
        user = need_csrf(request, csrf)
        need_delete_rights(user)
        try:
            proj = store.project(pid)
        except KeyError:
            raise HTTPException(404, "No such project.")
        if confirm_name.strip() != proj["name"]:
            raise HTTPException(400, f"Type the project name exactly ({proj['name']}) to delete it.")
        try:
            gone = store.delete_project(pid)
        except RuntimeError as exc:
            raise HTTPException(409, str(exc))
        audit.log(user["u"], "project-deleted", f"{pid} ({gone} reviews)", ip(request))
        return RedirectResponse(f"/?deleted={proj['name'][:60]}", status_code=303)

    @app.post("/runs/{rid}/delete")
    def delete_run(request: Request, rid: str, csrf: str = Form(...)):
        user = need_csrf(request, csrf)
        need_delete_rights(user)
        try:
            pid = store.delete_run(rid)
        except KeyError:
            raise HTTPException(404, "No such review.")
        except RuntimeError as exc:
            raise HTTPException(409, str(exc))
        audit.log(user["u"], "review-deleted", rid, ip(request))
        return RedirectResponse(f"/projects/{pid}", status_code=303)

    # --- settings ---------------------------------------------------------------------------------------
    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, saved: int = 0):
        return page("settings.html", request, ai=ai.get(), saved=saved, tokens=git_tokens.status(),
                    can_save_tokens=git_tokens.can_save(), token_safe=token_safe(request),
                    error=request.query_params.get("error", ""))

    @app.post("/settings")
    def save_settings(request: Request, csrf: str = Form(...), base_url: str = Form(""), model: str = Form(""),
                      key: str = Form(""), github_token: str = Form(""), bitbucket_token: str = Form(""),
                      remove_github: str = Form(""), remove_bitbucket: str = Form("")):
        user = need_csrf(request, csrf)
        if mode == "web" and not user.get("a"):
            raise HTTPException(403, "Only an administrator can change settings.")
        if base_url and not base_url.startswith(("https://", "http://localhost", "http://127.0.0.1",
                                                  "http://llm-gateway")):
            raise HTTPException(400, "The gateway address must use https (or be a local/ATLAS gateway).")
        ai.save(base_url, model, key or None)
        if (github_token.strip() or bitbucket_token.strip()) and not token_safe(request):
            raise HTTPException(400, "Tokens can only be entered over HTTPS or on this computer (localhost).")
        for host, tok, rm in (("github.com", github_token, remove_github), ("bitbucket.org", bitbucket_token, remove_bitbucket)):
            if rm:
                git_tokens.remove(host)
                audit.log(user["u"], "repo-token-removed", host, ip(request))
            elif tok.strip():
                try:
                    git_tokens.save(host, tok)
                except ValueError as exc:
                    from urllib.parse import quote
                    return RedirectResponse("/settings?error=" + quote(str(exc)), status_code=303)
                audit.log(user["u"], "repo-token-saved", host, ip(request))
        audit.log(user["u"], "settings-saved", f"base_url={'set' if base_url else 'none'} key={'changed' if key else 'kept'}",
                  ip(request))
        return RedirectResponse("/settings?saved=1", status_code=303)

    app.state.store, app.state.worker, app.state.users = store, worker, users
    return app


def main_web(argv: list[str] | None = None) -> int:
    import uvicorn
    from platformdirs import user_data_dir
    p = argparse.ArgumentParser(prog="code-reviewer-web", description="Run Code Reviewer as a web app.")
    p.add_argument("command", nargs="?", choices=["serve", "add-user"], default="serve")
    p.add_argument("username", nargs="?")
    p.add_argument("--admin", action="store_true", help="with add-user: may change settings")
    p.add_argument("--data", default=os.environ.get("CODE_REVIEWER_DATA", user_data_dir("code-reviewer-web", "TForge")))
    p.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to serve the office network")
    p.add_argument("--port", type=int, default=8600)
    p.add_argument("--https", action="store_true", help="set when served behind HTTPS (marks cookies Secure)")
    a = p.parse_args(argv)
    data = Path(a.data)
    data.mkdir(parents=True, exist_ok=True)
    if a.command == "add-user":
        if not a.username:
            p.error("add-user needs a username")
        pw = getpass.getpass(f"Password for {a.username} (12+ characters): ")
        if pw != getpass.getpass("Again: "):
            print("Passwords do not match.", file=sys.stderr)
            return 1
        Users(data / "users.json").add(a.username, pw, admin=a.admin)
        print(f"User {a.username} saved{' (admin)' if a.admin else ''}.")
        return 0
    if not Users(data / "users.json").any():
        print("No users yet. Create one first: code-reviewer-web add-user NAME --admin", file=sys.stderr)
        return 1
    if not shutil.which("git"):
        print("Note: git is not installed, so repository links won't work; zip uploads will.")
    uvicorn.run(create_app("web", data, secure_cookies=a.https), host=a.host, port=a.port, log_level="info")
    return 0
