"""The product and development plan drawn up from a project brief (see brief.py): no AI, the same every time."""

from __future__ import annotations

import re

from . import timefmt
from .brief import (CONTINGENCY, DEFAULT_SIZE, FOCUS, HOURS_FULL_TIME, LEVEL_ORDER, LEVELS, NOT_AN_ANSWER, QUESTIONS,
                    SIZE_DAYS, _conditions, _date, _label, _lines, _set, _weeks, _yes, advice, answered, normalise,
                    progress, timeline)

# --- the plan ------------------------------------------------------------------------------------------------
# Built as blocks, then written as Markdown (the download) or shown by the plan page's template (escaped there), so
# text from the brief can never become markup in either.

TYPE_GUIDE = {
    "web_app": ("One web application with a server-side API and a database, deployed as one unit (a modular "
                "monolith), until there is a real reason to split it.", [
        "Supported browsers agreed (current Chrome, Edge, Safari and Firefox); a layout that works on phones if "
        "people use it on the move.",
        "Every form protected against cross-site request forgery; security headers on every page.",
        "Server-side checks for every permission; the interface only hides what the server already refuses."]),
    "mobile": ("A mobile app that talks to a backend API. The app holds no secrets; the API checks every "
               "permission.", [
        "One cross-platform code base (React Native or Flutter) unless device features call for native Swift and "
        "Kotlin.",
        "App Store and Google Play accounts, signing keys and review time planned: the first review can take days.",
        "OWASP MASVS for mobile security: secure storage on the device, certificate checks, no keys in the app.",
        "What works without a connection is decided before design.",
        "A minimum supported operating-system version agreed; old app versions can be forced to update."]),
    "api": ("An API service whose contract is written first (OpenAPI) and versioned from v1.", [
        "The OpenAPI specification reviewed with the consumers before building, and published for them.",
        "A versioning rule (for example /v1/) and a notice period before anything is removed.",
        "Every call authenticated (API keys or OAuth 2.0 client credentials) and rate-limited per client.",
        "Requests that create or pay for something can be safely retried (idempotency keys).",
        "Checked against the OWASP API Security Top 10."]),
    "internal_tool": ("A small application or set of scripts with scheduled jobs: as simple as possible, and easy "
                      "to see what it did.", [
        "Every run logged with its outcome; a failure alerts a named person.",
        "Runs are safe to repeat: running twice does not duplicate work.",
        "Credentials for the systems it uses come from a secret store, with the least access it needs.",
        "A manual way to re-run or stop it."]),
    "platform": ("Several parts (for example a web app, an API and background workers) in one repository where "
                 "possible, sharing one way to build, test and deploy.", [
        "Clear boundaries between the parts, each with an owner and an interface (an API contract or events).",
        "Start with the fewest deployable parts that work; split only where load or team structure requires it.",
        "An end-to-end test across the parts for every main journey.",
        "Central logging and tracing, so one request can be followed through every part."]),
    "ai_agent": ("An application that calls the AI model through one internal layer that applies the controls to "
                 "every call: allowed models, masking, logging, limits and refusal handling.", [
        "An evaluation set: real examples with the expected result, run on every change to prompts, tools or "
        "models, with an accuracy target each release must meet.",
        "The tools the AI can use are limited to what each task needs; actions with real effect need a person's "
        "approval.",
        "Content from users, documents, code and web pages is treated as data, never as instructions (prompt "
        "injection).",
        "Cost and rate limits per user and per day; what happens when the provider is down is designed, not "
        "discovered.",
        "OWASP Top 10 for LLM applications and NIST SP 800-218A (secure development for generative AI)."]),
    "data": ("A pipeline of steps (extract, check, transform, load) that can be re-run safely, with reports reading "
             "from the result.", [
        "Data checks at every step; bad records are set aside and reported, never silently dropped.",
        "Any past period can be re-run and gives the same result.",
        "Every figure in a report can be traced back to its source data.",
        "Read-only access to the source systems wherever possible."]),
    "desktop": ("A desktop application with signed installers and automatic updates.", [
        "Installers signed for each operating system (Windows code signing, Apple notarisation).",
        "Updates are checked against a signature before they are installed.",
        "Crash reports without personal information."]),
    "library": ("A package with a small, documented public interface and semantic versioning.", [
        "Breaking changes only in a new major version, each listed in the changelog.",
        "Tested on every supported language version.",
        "Published from CI, signed, with a software bill of materials.",
        "Usage documentation with examples for every public function or command."]),
    "website": ("A content website: a static site or a content management system, served through a CDN.", [
        "Content owners can update pages without a developer.",
        "Titles, descriptions and a sitemap for search engines; analytics with a cookie notice where needed.",
        "Accessibility (WCAG 2.2 AA) checked on every page template.",
        "Forms protected against spam and abuse."]),
}
RECOMMENDED_STACK = {
    "mobile": "React Native with TypeScript (or Flutter) for the app; Python with FastAPI or TypeScript on Node.js LTS "
              "for the API; PostgreSQL.",
    "data": "Python with SQL; PostgreSQL for the results; scheduled jobs from the CI system or a scheduler.",
    "library": "The language of the people who will use it, on its current supported version.",
    "website": "A static site generator or the content management system the content owners already know.",
    "desktop": "Electron or Tauri with TypeScript for one code base on every operating system, or the platform's "
               "own toolkit when deep integration is needed.",
}
DEFAULT_STACK = ("Python (current supported version) with FastAPI, or TypeScript on the current Node.js LTS; "
                 "PostgreSQL for data; a React + TypeScript front end where a rich interface is needed.")
LANG_STANDARDS = (
    (r"python|django|fastapi|flask", "Python: a supported version; Ruff for linting and formatting; type checks "
     "with mypy or Pyright; pytest; dependencies locked (uv or pip-tools)."),
    (r"typescript|javascript|node|react|next|vue|angular|svelte|electron", "TypeScript: strict mode on the current "
     "Node.js LTS; ESLint and Prettier; Vitest or Jest; Playwright for browser tests; the lock file committed."),
    (r"\bjava\b|spring|kotlin", "Java/Kotlin: a supported LTS JDK; Checkstyle or ktlint and SpotBugs; JUnit 5; "
     "locked versions in Gradle or Maven."),
    (r"c#|\.net|dotnet", "C#/.NET: a supported .NET LTS; the .NET analysers with warnings treated as errors; xUnit; "
     "central package versions."),
    (r"\bgo\b|golang", "Go: gofmt, go vet and golangci-lint; the standard testing package; go.sum committed."),
    (r"php|laravel|symfony", "PHP: a supported version; PHPStan and PHP-CS-Fixer; PHPUnit; composer.lock committed."),
    (r"flutter|dart", "Dart/Flutter: dart analyze with the recommended lints; flutter test; pubspec.lock committed."),
    (r"swift", "Swift: SwiftLint; XCTest."),
    (r"rust", "Rust: rustfmt and clippy; cargo test; Cargo.lock committed."),
)
QUALITY_SUGGESTION = {"availability": "99% for an internal tool, 99.9% for a customer-facing system",
                      "rto": "the same working day", "rpo": "up to a day (daily backups); up to an hour for "
                      "financial or customer records"}


def _roles_table(text: str) -> list[list[str]]:
    rows = []
    for ln in _lines(text):
        if NOT_AN_ANSWER.search(ln):
            continue
        role, _, may = ln.partition(":")
        rows.append([role.strip(), may.strip() or "(not described)"])
    return rows


def plan(b: dict, project_name: str, today: str) -> list[tuple]:
    b = normalise(b)
    day = _date(today) or timefmt.now().date()
    cond = _conditions(b)
    kinds, groups, caps = _set(b, "data_kinds"), _set(b, "user_groups"), _set(b, "capabilities")
    personal, ai = cond["personal"], cond["ai"]
    external = b.get("audience") in ("external", "both") or bool(groups & {"customers", "partners", "public"})
    ptype = b.get("project_type", "")
    labels = lambda key: [_label(key, v) for v in (b.get(key) or []) if v != "none"]  # noqa: E731

    def one(key: str, missing: str = "(not answered yet)") -> str:
        if not answered(b, key):
            return missing
        if QUESTIONS[key].kind == "yesno":
            return "Yes" if b[key] == "yes" else "No"
        return _label(key, b[key]) if QUESTIONS[key].options else b[key]

    p = progress(b)
    adv = advice(b, day)
    t = timeline(b, day)
    owner = one("owner", "the business owner")
    owner_s = owner[0].upper() + owner[1:]          # at the start of a sentence
    blocks: list[tuple] = [("h1", f"Product and development plan: {project_name}")]
    n = [0]

    def h2(title: str) -> None:
        n[0] += 1
        blocks.append(("h2", f"{n[0]}. {title}"))

    blocks.append(("p", f"Drawn up by the Code Reviewer from the project brief on {today}. It changes whenever the "
                        "brief changes. No AI was used: the same answers always give the same plan."))
    blocks.append(("p", f"Brief: {p['done']} of {p['total']} essential questions answered. "
                        f"{sum(1 for a in adv if a['level'] in ('stop', 'must'))} item(s) to settle before design, "
                        f"{sum(1 for a in adv if a['level'] == 'should')} more to answer or fix (see \"Open questions "
                        "and advice\")."))
    if any(a["level"] == "stop" for a in adv):
        blocks.append(("alert", "Stop: the brief describes a prohibited AI practice. Nothing below should be built "
                                "until that is removed (see \"Open questions and advice\")."))

    # 1. Summary
    h2("Summary")
    target_txt = f"{t['target']:%Y-%m-%d}" if t["target"] else "not set"
    status = ("" if not t["target"] or not t["must"] else
              f" ({_weeks(t['late_weeks'])} after the target)" if t["late_weeks"] else " (fits the target)")
    blocks.append(("dl", [("What it is", one("summary")), ("Kind of software", one("project_type")),
                          ("Business owner", one("owner")),
                          ("Team", ", ".join(m["name"] for m in t["members"]) or "(not answered yet)"),
                          ("Building starts", f"{t['start']:%Y-%m-%d}"),
                          ("Planned launch", (f"{t['launch']:%Y-%m-%d}" if t["must"] else
                                              "(list the must-have features to work it out)") + status),
                          ("Target", target_txt + (f", {one('deadline').split(':')[0].lower()}" if
                                                   answered(b, "deadline") else "")),
                          ("Budget", one("budget", "(not set)"))]))

    # 2. Problem and goals
    h2("The problem and the goals")
    blocks.append(("h3", "The problem"))
    blocks.append(("p", one("problem")))
    if answered(b, "current_way"):
        blocks.append(("h3", "How it is done today"))
        blocks.append(("p", b["current_way"]))
    if answered(b, "evidence"):
        blocks.append(("h3", "Why we know it is needed"))
        blocks.append(("p", b["evidence"]))
    blocks.append(("h3", "Success measures"))
    blocks.append(("ul", _lines(b.get("goals", "")) or ["(not answered yet)"]))
    blocks.append(("p", "Each measure is checked after launch (phase 6) and every quarter after that."))
    blocks.append(("h3", "Not in scope"))
    blocks.append(("ul", _lines(b.get("non_goals", "")) or ["(not answered yet: say what it will not do)"]))
    blocks.append(("h3", "Why build it"))
    blocks.append(("p", one("alternatives", "(not answered yet: record which existing products were considered and "
                                            "why building was chosen)")))
    if answered(b, "constraints"):
        blocks.append(("h3", "Constraints"))
        blocks.append(("p", b["constraints"]))

    # 3. Users
    h2("Users and what they do")
    blocks.append(("dl", [("Who uses it", one("audience")), ("User groups", ", ".join(labels("user_groups")) or
                           "(not answered yet)"), ("Number of users", one("user_count")),
                          ("Where they are", ", ".join(labels("regions")) or "(not answered yet)"),
                          ("Sign-in", ", ".join(labels("sign_in")) or "(not answered yet)")] +
                   ([("MFA for admins and staff", one("mfa_admin"))] if cond["staff_accounts"] else [])))
    blocks.append(("h3", "Main journeys (each one is an end-to-end test before launch)"))
    blocks.append(("ul", _lines(b.get("journeys", "")) or ["(not answered yet)"]))
    if cond["accounts"]:
        blocks.append(("h3", "Who can do what"))
        rows = _roles_table(b.get("roles", ""))
        blocks.append(("table", [["Type of user", "What they can see and do"]] + rows) if rows else
                      ("p", "(not answered yet: one line per type of user, for example \"Developer: upload code and "
                            "see the reviews of their own projects\" and \"Admin: add and remove users, change "
                            "settings\")"))
        blocks.append(("p", "Every page and action checks this on the server, and every record is checked against "
                            "the person asking (owner or assignment), not only hidden in the interface."))

    # 4. Scope
    h2("Scope and priorities")

    def ftable(fs: list[tuple[str, str]]) -> tuple:
        return ("table", [["Feature", "Size", "About"]] +
                [[f, s or f"{DEFAULT_SIZE} (assumed)", f"{SIZE_DAYS[s or DEFAULT_SIZE]} developer-days"]
                 for f, s in fs])
    blocks.append(("h3", f"Must-have: the first release ({t['must_days']} developer-days)"))
    blocks.append(ftable(t["must"]) if t["must"] else ("p", "(not answered yet)"))
    blocks.append(("h3", f"Should-have ({t['should_days']} developer-days)"))
    blocks.append(ftable(t["should"]) if t["should"] else ("p", "(none listed)"))
    blocks.append(("h3", "Later"))
    blocks.append(ftable(t["later"]) if t["later"] else ("p", "(none listed)"))
    total = t["must_days"] + t["should_days"] + t["later_days"]
    if total and not (t["should"] or t["later"]):
        blocks.append(("p", "Only must-have features are listed. Add should-have features too, so there is something "
                            "to move when time runs short instead of missing the date."))
    elif total:
        blocks.append(("p", f"Must-haves are {round(100 * t['must_days'] / total)}% of the listed work. Keeping them "
                            "to about 60% leaves room to absorb surprises; should-haves are dropped first if time "
                            "runs short (DSDM MoSCoW)."))

    # 5. Timeline
    h2("Timeline")
    if t["must"] and t["target"]:
        blocks.append(("alert" if t["late_weeks"] else "p",
                       f"Planned launch {t['launch']:%Y-%m-%d}, {_weeks(t['late_weeks'])} after the target "
                       f"{t['target']:%Y-%m-%d}. See \"Open questions and advice\" for the options." if
                       t["late_weeks"] else f"Planned launch {t['launch']:%Y-%m-%d}, within the target "
                       f"{t['target']:%Y-%m-%d} with {_weeks((t['target'] - t['launch']).days // 7)} to spare."))
    blocks.append(("table", [["Phase", "Length", "From", "To", "Done when"]] +
                   [[r["phase"], _weeks(r["weeks"]), f"{r['start']:%Y-%m-%d}", f"{r['end']:%Y-%m-%d}", r["done"]]
                    for r in t["rows"]]))
    builders = t["builders"]
    cap_line = (f"Building capacity: {t['weekly_hours']:g} hours a week from {len(builders)} "
                f"{'person' if len(builders) == 1 else 'people'}" if builders else
                f"Building capacity: one full-time developer is assumed ({HOURS_FULL_TIME} hours a week), because "
                "the team lists nobody who builds")
    how = [f"Must-have work: {len(t['must'])} feature(s), about {t['must_days']} developer-days (S about 3, M about "
           "5, L about 12, XL about 25; a feature without a size counts as M).",
           cap_line + (" (people without hours counted as full-time)" if builders and not t["hours_known"] else "") +
           f". At a focus factor of {FOCUS} (time lost to meetings, reviews, support and interruptions) that is "
           f"about {t['capacity']:.1f} finished developer-days a week. Replace it with the measured pace after three "
           "to five sprints.",
           f"Contingency of {int(CONTINGENCY * 100)}% on phases 1 to 4. If unused, it goes to should-have features.",
           "Calendar weeks: leave and public holidays are not subtracted."]
    if any(m["ai"] for m in t["members"]):
        how.append("AI coding assistants are not counted as capacity; any speed-up shows in the measured pace.")
    blocks.append(("h3", "How the timeline was worked out"))
    blocks.append(("ul", how))
    if t["sprints"] and not t["uses_sprints"]:
        blocks.append(("h3", "Order of work, week by week"))
        blocks.append(("table", [["Week", "From", "To", "Work"]] +
                       [[str(s["n"]), f"{s['start']:%Y-%m-%d}", f"{s['end']:%Y-%m-%d}", "; ".join(s["work"])]
                        for s in t["sprints"]]))
        blocks.append(("p", "Finished features are shown to the business owner as they are done."))
    elif t["sprints"]:
        blocks.append(("h3", f"Sprint plan ({t['sprint_weeks']}-week sprints)"))
        blocks.append(("table", [["Sprint", "From", "To", "Work"]] +
                       [[str(s["n"]), f"{s['start']:%Y-%m-%d}", f"{s['end']:%Y-%m-%d}", "; ".join(s["work"])]
                        for s in t["sprints"]]))
        blocks.append(("p", "Each sprint ends with a demo to the business owner, who accepts or rejects each "
                            "feature against its journey."))
    after = [f"Should-have features: about {_weeks(t['should_weeks'])} of building after launch (or earlier, from "
             "unused contingency)."] if t["should"] else []
    if t["later"]:
        after.append(f"Later features: about {_weeks(t['later_weeks'])} of building.")
    if after:
        blocks.append(("h3", "After the first release"))
        blocks.append(("ul", after))

    # 6. Team and ways of working
    h2("Team and ways of working")
    if t["members"]:
        blocks.append(("table", [["Person", "Role", "Hours a week", "Counted in the timeline"]] +
                       [[m["name"], m["role"] or "(not given)", "-" if m["ai"] else
                         (f"{m['hours']:g}" if m["hours"] is not None else "(not given)"),
                         "No (AI assistant)" if m["ai"] else ("Yes" if m["builds"] else "No")]
                        for m in t["members"]]))
    else:
        blocks.append(("p", "(team not answered yet)"))
    method = b.get("methodology", "")
    blocks.append(("ul", [
        {"scrum": f"Sprints of {_weeks(t['sprint_weeks'])}: planning at the start, a short daily check-in, a demo "
                  "and a retrospective at the end.",
         "kanban": "Continuous flow: a limit on work in progress, a weekly priorities meeting with the business "
                   "owner and a demo every two weeks.",
         "cycles": "Fixed cycles of several weeks with variable scope: work is shaped before a cycle and the team "
                   "cuts scope to finish inside it."}.get(method, "Recommended: two-week sprints with planning, a "
                                                                  "demo and a retrospective (method not chosen yet)."),
        f"{owner_s} decides priorities and accepts finished work; the developers decide how it is built.",
        "Definition of Ready (before work starts on an item): it has acceptance criteria, a size, and nothing "
        "blocks it.",
        "Definition of Done (before an item counts as finished): code reviewed, tests written and passing, the Code "
        "Reviewer passes with nothing at MED or above, documentation updated, deployed to the test environment and "
        f"accepted by {owner}.",
    ]))
    if answered(b, "dependencies"):
        blocks.append(("h3", "Dependencies"))
        blocks.append(("table", [["Depends on", "Owner", "Needed by"]] +
                       [[d, owner, f"{t['rows'][1]['start']:%Y-%m-%d} (design)"] for d in _lines(b["dependencies"])]))

    # 7. Architecture
    h2("Architecture and technology")
    arch, notes = TYPE_GUIDE.get(ptype, ("(choose the kind of software to get the recommended architecture)", []))
    blocks.append(("p", arch))
    blocks.append(("dl", [("Languages and frameworks", one("stack", "Recommended: " + RECOMMENDED_STACK.get(
                              ptype, DEFAULT_STACK))),
                          ("Data", one("data_store", "Recommended: a relational database (PostgreSQL)")),
                          ("Runs on", one("hosting")), ("Data stored in", one("hosting_region")),
                          ("Code lives in", one("repository", "Recommended: Bitbucket or GitHub, with the Code "
                                                              "Reviewer on every pull request"))]))
    if notes:
        kind = _label("project_type", ptype).split(" (")[0].lower()
        blocks.append(("h3", f"What matters for this kind of software ({kind})"))
        blocks.append(("ul", notes))
    blocks.append(("h3", "Environments"))
    blocks.append(("ul", [
        "Development (each developer's machine), test (shared, for demos and acceptance) and production.",
        "Settings and secrets come from the environment, never from the code; the same code runs in every "
        "environment (Twelve-Factor App).",
        "Test and development use the same database and service versions as production, with made-up data: never "
        "real personal information.",
    ]))
    blocks.append(("h3", "Decisions to write down (architecture decision records)"))
    blocks.append(("ul", ["Each important decision (language, database, hosting, sign-in, how the parts talk) is "
                          "recorded in a short note in the repository: the context, the choice and the alternatives "
                          "rejected, so later developers know why."]))

    # 8. Engineering standards
    h2("Engineering standards")
    std = []
    br = b.get("branching", "")
    std.append({"trunk": "Short-lived branches, merged into main at least daily.",
                "feature": "A branch and pull request per feature; keep each one small (a few days at most).",
                "gitflow": "GitFlow with develop and release branches (consider short-lived branches for faster "
                           "delivery)."}.get(br, "Recommended: short-lived branches merged into main at least daily "
                                                 "(trunk-based development, DORA)."))
    cr = b.get("code_review", "")
    std.append({"every_change": "Every change is reviewed by another person and passes the Code Reviewer before "
                                "it is merged.",
                "tool_only": "Every change passes the Code Reviewer and the tests before it is merged; a second "
                             "person reviews changes to security, money or data deletion.",
                "large_only": "Larger changes are reviewed by another person (recommended: every change)."}.get(
        cr, "Recommended: every change reviewed by another person and passing the Code Reviewer before merge."))
    std.append("The CI pipeline on every pull request: build, lint and formatting, type checks, unit and integration "
               "tests, the Code Reviewer (strict: fails at MED), then deploy to test. Production is deployed only "
               "from main, by the pipeline.")
    tests = _set(b, "testing")
    std.append("Tests: many fast unit tests for the logic, integration tests for the database and outside services, "
               "and an end-to-end test for every main journey (section 3)" +
               (", plus load tests against the quality targets" if "performance" in tests or external else "") +
               ". About 80% coverage of the core logic as a floor, not a goal in itself.")
    std.append({"continuous": "Every change that passes the checks is released.",
                "sprint": "A release at the end of every sprint or cycle.",
                "monthly": "A release about every month.",
                "milestones": "Releases at milestones (consider smaller, more frequent releases)."}.get(
        b.get("releases", ""), "Recommended: release at least at the end of every sprint.") +
        " Every release has a version number (semantic versioning), a changelog entry and a way to roll back.")
    std.append("Dependencies are locked, updated at least monthly by an automated tool (Dependabot or Renovate) and "
               "checked for known vulnerabilities on every change.")
    std.append("Documentation in the repository: a README that sets up the project in one command, the decision "
               "records, an operations runbook" + (", and the API reference" if "api" in caps or ptype == "api"
                                                    else "") + ".")
    std.append("Monitoring from day one in production: health checks, error alerts, structured logs without "
               "personal information, and the four DORA measures (how often it is released, how long a change "
               "takes to go live, how many releases fail, how quickly it recovers).")
    langs = [s for pat, s in LANG_STANDARDS if re.search(pat, b.get("stack", "") or RECOMMENDED_STACK.get(
        ptype, DEFAULT_STACK), re.I)]
    blocks.append(("ul", std + langs))

    # 9. Security
    h2("Security requirements")
    level = "Level 2" if external or personal else "Level 1"
    reqs = [f"Verified against OWASP ASVS 5.0 {level} before launch; developed following NIST SSDF (SP 800-218).",
            "A threat model of every entry point and trust boundary (STRIDE) during design, updated when the design "
            "changes.",
            "Every route requires sign-in unless it is deliberately public; permissions are checked on the server "
            "for every action.",
            "Secrets come from the environment or a secret store, never from the code; .env files are never "
            "committed.",
            "Security events are logged (sign-ins, failed sign-ins, permission and user changes), without personal "
            "information in the logs (ISO/IEC 27001 A.8.15).",
            "All traffic is encrypted (HTTPS); stored personal or confidential information is encrypted."]
    if "password" in _set(b, "sign_in"):
        reqs.append("Passwords are hashed with argon2 or bcrypt, sign-in is rate-limited, and reset links expire.")
    if cond["staff_accounts"]:
        reqs.append("Admins and staff sign in with a second factor (MFA).")
    if external:
        reqs.append("Internet-facing: security headers (CSP, HSTS, frame protection) and rate limiting on sign-in, "
                    "password reset and any AI endpoint.")
    capreq = {"uploads": "File uploads: type and size limits, stored outside the web root under generated names, "
                         "scanned for malware.",
              "exports": "Exports: only for those allowed, logged, and limited to the fields the purpose needs.",
              "bulk": "Bulk actions: limited to records the person may change, confirmed, and logged.",
              "approvals": "Approvals: nobody may approve their own request; every approval is recorded.",
              "payments": "Payments: through the payment provider's hosted page; no card numbers stored.",
              "messages": "Messages: no ID numbers, passwords or other sensitive information in email or SMS.",
              "api": "API: every call authenticated and authorised like a page; keys can be revoked.",
              "jobs": "Background jobs: run with the least access they need, and their failures alert someone.",
              "repos": "Repository connections: read-only access tokens with the narrowest scope, stored encrypted, "
                       "never shown again after saving; code from a repository is treated as untrusted (it may try "
                       "to run commands through build files or git settings)."}
    reqs += [capreq[c] for c in capreq if c in caps]
    if "confidential" in kinds:
        reqs.append("Confidential company information: access limited to those who need it, encrypted at rest, and "
                    "never sent to outside services (including AI providers) without masking.")
    blocks.append(("ul", reqs))

    # 10. Information and privacy
    h2("Information and privacy")
    if not personal:
        blocks.append(("p", "No information about people is planned." if "none" in kinds or kinds == {"confidential"}
                       else "(Not answered yet: what information it will hold.)"))
        if "confidential" in kinds:
            blocks.append(("p", "It holds confidential company information: see the security requirements."))
    else:
        blocks.append(("dl", [("Information held", ", ".join(labels("data_kinds"))), ("Why it is needed",
                               one("data_purpose")), ("Where it comes from", ", ".join(labels("data_sources")) or
                               "(not answered yet)"), ("How many people", one("data_volume")),
                              ("Kept for", one("retention")), ("Shared with", one("sharing", "(none listed)")),
                              ("Stored in", one("hosting_region"))]))
        duties = ["POPIA's eight conditions for lawful processing (s8 to s25): accountability, processing "
                  "limitation, purpose specification, further processing, information quality, openness, security "
                  "safeguards and the person's right of access and correction.",
                  "A personal information impact assessment before design is finished (POPIA Regulations, "
                  "regulation 4(1)(b)).",
                  "A privacy notice telling people what is collected, why and who receives it (s18).",
                  "Breach notification to the Information Regulator and the people affected (s22)."]
        if kinds & {"health", "special"}:
            duties.append("Special personal information: only on a ground in s27 to s33 "
                          f"(ground: {one('special_ground', 'not recorded yet')}).")
        if cond["children"]:
            duties.append("Children's information: a competent person's consent (s34, s35).")
        if _yes(b, "marketing"):
            duties.append("Direct marketing only with recorded opt-in consent, and an opt-out in every message (s69).")
        if _yes(b, "automated_decisions"):
            duties.append("Automated decisions about people: a way to challenge them and a person who reviews them "
                          "(s71).")
        if cond["abroad"]:
            duties.append("Transfer outside South Africa only on a s72 ground "
                          f"(ground: {one('transfer_basis', 'not recorded yet')}).")
        if "EU" in _set(b, "regions"):
            duties.append("GDPR for EU users (Art 3(2)), including a data protection impact assessment where Art 35 "
                          "requires it.")
        if "cards" in kinds:
            duties.append("PCI DSS for card payments; card numbers stay with the payment provider.")
        blocks.append(("h3", "Duties that apply"))
        blocks.append(("ul", duties))

    # 11. AI
    if ai:
        h2("AI")
        high, prohibited = _set(b, "ai_high_risk") - {"none"}, _set(b, "ai_prohibited") - {"none"}
        tier = ("Prohibited (EU AI Act Art 5): must not be built" if prohibited else
                "High-risk (EU AI Act Annex III)" if high else
                "Limited risk: transparency duties (EU AI Act Art 50)" if external else
                "Minimal risk (internal use, no decisions about people)")
        blocks.append(("dl", [("What the AI does", one("ai_purpose")), ("Providers", one("ai_providers")),
                              ("Models", one("ai_models", "(any model of the approved providers)")),
                              ("Risk tier", tier),
                              ("People's or confidential information sent to it", one("ai_personal")),
                              ("Acts on its own", one("ai_acts")), ("A person checks its output",
                                                                    one("ai_human_review"))]))
        controls = ["An evaluation set before building the AI features: real examples with the expected result, run "
                    "on every change to prompts, tools or models, with an accuracy target each release must meet.",
                    "Every AI call logged: model, provider, time, user, token usage and outcome (ISO/IEC 42001 "
                    "A.6.2.8, EU AI Act Art 12).",
                    "A refusal or an error from the model is shown as such, never as an empty or made-up answer.",
                    "Only the approved providers and models in the code (checked by every review).",
                    "Prompt-injection and jailbreak tests before launch.",
                    "An AI system impact assessment (ISO/IEC 42001 A.5, ISO/IEC 42005) before design."]
        if _yes(b, "ai_acts"):
            controls.append("The AI's tools are limited to what each task needs; actions that change records, code "
                            "or money need a person's approval.")
        if _yes(b, "ai_personal"):
            controls.append("Only the information each task needs is sent, masked first (names, secrets, identifying "
                            "details), under an agreement that the provider does not train on it.")
        if b.get("ai_disclosure") != "no":
            controls.append("Users are told when they deal with AI, and AI-made content is labelled.")
        if high:
            controls.append("High-risk duties: risk management, data governance, technical documentation, human "
                            "oversight, accuracy and robustness testing (EU AI Act Art 9 to 15).")
        blocks.append(("h3", "AI controls"))
        blocks.append(("ul", controls))

    # 12. Quality targets
    h2("Quality targets")

    def target_of(key: str) -> str:
        return one(key, f"(not set; suggested: {QUALITY_SUGGESTION[key]})") if key in QUALITY_SUGGESTION else one(key)
    blocks.append(("table", [["Target", "Agreed value"], ["Availability", target_of("availability")],
                             ["Longest acceptable outage", target_of("rto")],
                             ["Data that may be lost", target_of("rpo")],
                             ["Speed", one("performance", "(not set)")],
                             ["Accessibility (WCAG 2.2 AA)", one("accessibility")],
                             ["Languages", one("languages", "(not set)")], ["Backups", one("backups")]]))

    # 13. Risks
    h2("Risks")
    risk_rows = []
    if t["late_weeks"]:
        risk_rows.append(["The must-haves do not fit before the target date", "High", "High",
                          "Agree the trade-off now (see \"Open questions and advice\") and review progress every "
                          "sprint against this timeline.", owner_s])
    if len(builders) == 1:
        risk_rows.append(["One developer: work stops if they are away, and nobody else knows the code", "Medium",
                          "High", "Decision records and a runbook in the repository; a second person reviews risky "
                          "changes.", owner_s])
    if t["unsized"]:
        risk_rows.append([f"{t['unsized']} must-have feature(s) not sized, so the timeline is uncertain", "Medium",
                          "Medium", "Size them during design and update the brief.", owner_s])
    if ai:
        risk_rows.append(["The AI gives wrong or inconsistent answers", "Medium", "High", "Evaluation set with an "
                          "accuracy target; a person checks output that is acted on; results logged.", owner_s])
    if b.get("hosting") == "undecided":
        risk_rows.append(["Hosting not decided, so the foundation phase cannot start", "Medium", "Medium",
                          "Decide hosting in phase 0.", owner_s])
    for d in _lines(b.get("dependencies", "")):
        risk_rows.append([f"Dependency: {d}", "Medium", "Medium", "Agree a date with whoever controls it; track it "
                          "every week.", owner_s])
    for r in _lines(b.get("risks", "")):
        risk_rows.append([r, "(to assess)", "(to assess)", "(to agree in phase 0)", owner_s])
    blocks.append(("table", [["Risk", "Likelihood", "Impact", "What we will do", "Owner"]] + risk_rows) if risk_rows
                  else ("p", "(no risks listed yet: add what could go wrong)"))

    # 14. Phase checklists
    h2("Checklist for each phase")
    phase0 = [f"{owner_s} signs off this brief and this plan.", "Every item under \"Settle before design starts\" is "
              "resolved.", "The trade-off is agreed: what gives first if time runs short."]
    if personal:
        phase0 += ["Personal information impact assessment done and signed by the Information Officer.",
                   "Operator agreements (POPIA s21) with every outside service that receives personal information."]
    if cond["abroad"]:
        phase0.append("The legal basis for the transfer outside South Africa is recorded (POPIA s72).")
    if ai:
        phase0.append("AI system impact assessment done (ISO/IEC 42001 A.5).")
    for s in sorted(_set(b, "sector") - {"none"}):
        phase0.append(f"Compliance check: {_label('sector', s).lower()}.")
    blocks.append(("h3", "Phase 0: Agree the brief"))
    blocks.append(("check", phase0))
    blocks.append(("h3", "Phase 1: Design"))
    blocks.append(("check", [
        "Architecture and data-flow diagram, including every outside service and connected system.",
        "Threat model of every entry point and trust boundary (STRIDE), reviewed by a senior developer.",
        "Who-can-do-what rules from section 3, with the record-ownership rule for each kind of record."
        if cond["accounts"] else "Access rules for the system and its connections.",
        "Data model with a retention period and deletion job for each kind of record." if personal else
        "Data model.",
        "Technology chosen from the approved stack and recorded as decision records.",
        "Must-have features broken into work items with acceptance criteria and sizes; the first sprint is ready.",
    ] + (["Evaluation set for the AI features collected, with the accuracy target agreed."] if ai else [])
      + (["Privacy notice drafted (POPIA s18)."] if personal else [])))
    blocks.append(("h3", "Phase 2: Foundation"))
    blocks.append(("check", [
        "Repository created with branch protection: changes reach main only through reviewed pull requests.",
        "CI pipeline running build, tests and the Code Reviewer (strict: fails at MED) on every change.",
        "Test and production environments created from scripts, with secrets in a secret store.",
        "Sign-in, logging, error alerts and a health check working end to end in an empty app.",
        "README with one-command setup; the first decision records written.",
    ]))
    blocks.append(("h3", "Phase 3: Build the must-haves"))
    blocks.append(("check", [f"Build: {f} (with tests)" for f, _ in t["must"]] +
                   [f"Journey works end to end: {j}" for j in _lines(b.get("journeys", ""))] +
                   ["Every security requirement met.",
                    "Every change passes the Code Reviewer with nothing at MED or above; nothing is parked as a "
                    "known issue (new project)."]))
    blocks.append(("h3", "Phase 4: Harden and verify"))
    phase4 = ["Security test of a running test copy (for example OWASP ZAP).",
              "Load test against the speed and availability targets.",
              "A backup restored and checked.",
              f"Acceptance test of every main journey by {owner}.",
              "Final Code Reviewer review: Ready to release, with a senior's sign-off."]
    if ai:
        phase4.insert(1, "AI evaluation set passes its accuracy target; prompt-injection and jailbreak tests pass.")
    if _yes(b, "accessibility"):
        phase4.insert(1, "Accessibility check against WCAG 2.2 AA.")
    if personal:
        phase4.append("Privacy notice published; retention jobs tested.")
    blocks.append(("check", phase4))
    blocks.append(("h3", "Phase 5: Launch"))
    blocks.append(("check", [
        f"Go-live checklist signed off by {owner}.",
        "Monitoring and alerts in place for errors, outages and failed sign-ins.",
        "Rollback plan tested.",
        f"Incident and breach contact: {one('incident_contact', '(not named yet)')}.",
        f"Support after launch: {one('support_owner', '(not named yet)')}.",
    ] + (["App-store listings, screenshots and review submitted in time."] if ptype == "mobile" else [])
      + (["Data moved across from the current way of working, and checked."] if answered(b, "current_way") else [])))
    blocks.append(("h3", "Phase 6: Settle in, then run and grow"))
    blocks.append(("check", ["Success measures checked against their targets."] +
                   [f"Should-have: {f}" for f, _ in t["should"]] + [f"Later: {f}" for f, _ in t["later"]] + [
        "Dependencies updated at least monthly; the Code Reviewer runs on every change.",
        "This brief reviewed every quarter and whenever the scope changes; the project profile follows it.",
    ] + (["Retention jobs checked: records past their period are deleted."] if personal else [])))

    # 15. Open questions
    h2("Open questions and advice")
    if not adv:
        blocks.append(("p", "Nothing missing or contradictory was found in the brief."))
    for lvl in LEVEL_ORDER:
        items = [a for a in adv if a["level"] == lvl]
        if items:
            blocks.append(("h3", LEVELS[lvl][0]))
            blocks.append(("ul", [f"{a['text']}" + (f" ({a['why']})" if a["why"] and not a["text"].startswith(
                "Not answered") else "") + f" [{a['section']}]" for a in items]))

    # 16. The Code Reviewer
    h2("How the Code Reviewer will check this project")
    blocks.append(("ul", [
        "The project profile is filled in from this brief: owner, who can reach it, its users, the information it "
        "holds, where its users are, its AI providers and models, and its outside services.",
        "As a new project, every review fails at MED or above from the first commit, and nothing can be parked as a "
        "known issue.",
        "Any AI provider, model or outside service in the code that this brief does not list is a HIGH finding.",
    ]))
    return blocks


_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|])")


def _md(text: str, line_start: bool = True) -> str:
    """User text as Markdown that shows exactly what was typed and can never become markup."""
    text = re.sub(r"\s*\n\s*", " ", str(text)).strip()
    text = _MD_SPECIAL.sub(r"\\\1", text)
    if not line_start:
        return text
    text = re.sub(r"^(\d+)([.)])", r"\1\\\2", text)        # 1. would start a numbered list
    return re.sub(r"^([#+\-=])", r"\\\1", text)


def to_markdown(blocks: list[tuple]) -> str:
    out: list[str] = []
    for kind, content in blocks:
        if kind in ("h1", "h2", "h3"):
            out += ["#" * int(kind[1]) + " " + _md(content, line_start=False), ""]
        elif kind == "p":
            out += [_md(content), ""]
        elif kind == "alert":
            out += [f"**{_md(content)}**", ""]
        elif kind == "ul":
            out += [f"- {_md(x)}" for x in content] + [""]
        elif kind == "check":
            out += [f"- [ ] {_md(x)}" for x in content] + [""]
        elif kind == "dl":
            out += [f"- **{_md(k, line_start=False)}:** {_md(v, line_start=False)}" for k, v in content] + [""]
        elif kind == "table":
            head, *rows = content
            out.append("| " + " | ".join(_md(c, line_start=False) for c in head) + " |")   # a cell is never a list
            out.append("|" + "---|" * len(head))
            out += ["| " + " | ".join(_md(c, line_start=False) for c in r) + " |" for r in rows]
            out.append("")
    return "\n".join(out)
