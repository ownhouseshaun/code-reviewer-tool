"""Output 1: the plain-English review summary, for managers and project owners. No code.

It answers, in order: did it pass, what must be fixed, what threats that creates, what was checked, what
passed, what worked well, what to improve even so, what people still need to check, and what the review
could not do. Output 2 (the technical report, report.py) holds the code and the fixes.
"""

from __future__ import annotations

from collections import defaultdict

from . import report
from .models import Finding, Review, Severity, Status
from . import standards
from .regulations import CLAUSES, ORGANISATIONAL, clauses_for

# What each kind of finding means for the business, in one plain sentence.
THREATS = {
    "secrets": "Anyone who gets a copy of the code could use the project's passwords and keys.",
    "injection": "An attacker could make the app run their own code, queries or commands.",
    "authorization": "People could reach data or functions without logging in or without permission.",
    "authentication": "Accounts and logins could be guessed, stolen or taken over.",
    "cryptography": "Data that looks protected could be read by anyone who gets hold of it.",
    "transport": "Traffic could be intercepted and read or changed on its way.",
    "privacy": "Personal information could leak, which is a POPIA breach.",
    "data-egress": "Data could go to companies without the contracts POPIA requires.",
    "ai-provider": "Prompts, which often contain personal information, could go to AI companies without a checked "
                   "contract or approval.",
    "ai-risk": "The AI features could be manipulated into leaking data or doing things they shouldn't.",
    "ai-suggestion": "The AI review raised a possible issue that a person should confirm.",
    "dependencies": "Third-party code the project relies on has publicly known security holes.",
    "configuration": "Settings weaken the project's defences.",
    "licensing": "A licence could oblige TForge to publish its own code.",
    "quality": "The project is harder to keep safe as it changes.",
    "reliability": "Failures could go unnoticed.",
    "security": "General security weaknesses were found in the code.",
}

# Plain names for each check, as the summary's "What was checked" list shows them.
CHECK_NAMES = {
    "secrets": "Passwords, keys and tokens left in the code or its history",
    "semgrep": "Security holes in the code (injection, missing login checks, unsafe settings, AI and privacy rules)",
    "bandit": "General Python security problems",
    "pip-audit": "Known security holes in Python libraries",
    "npm-audit": "Known security holes in JavaScript libraries",
    "trivy": "Known holes in all libraries, container set-up and licences",
    "project-hygiene": "Project basics: secret files, tests, containers, ID numbers in files",
    "data-flows": "Where data goes: every outside service the code talks to",
    "strengths": "Good practices already in place",
    "routes": "Login and role checks on every route",
    "agent-tools": "What each tool an AI agent can call lets the model do",
    "ai-review": "AI review of each finding and of the riskiest files",
    "project-profile": "Project profile: owner and settings are in place",
    "consistency-check": "Consistency: the whole review ran twice and the two results were compared",
}

# Strengths that a finding in the same area contradicts.
CONTRADICTED_BY = {
    "Login checks": {"authorization"}, "Database": {"injection"}, "Secrets": {"secrets"},
    "Output escaping": {"injection"}, "Dependency lock": {"DEP-NO-LOCKFILE", "DEP-UNPINNED"},
    "Secret hygiene": {"HYG-GITIGNORE-ENV"}, "Container user": {"HYG-DOCKER-ROOT", "TRIVY-DS-0002"},
    "Automated tests": {"HYG-NO-TESTS"}, "Passwords": {"authentication"},
}

PLAIN_SEVERITY = {Severity.BLOCKER: "Must fix before release", Severity.HIGH: "Must fix before release",
                  Severity.MED: "Should fix soon", Severity.LOW: "Worth fixing"}


def _where(f: Finding) -> str:
    if f.file in (".", ""):
        return "whole project"
    return f"{f.file}, line {f.line}" if f.line else f.file


def _grouped(items: list[Finding]) -> list[tuple[Finding, list[Finding]]]:
    """Repeats of the same check become one line with a count, so the summary stays readable."""
    groups: dict[str, list[Finding]] = {}
    for f in items:
        groups.setdefault(f.rule_id, []).append(f)
    return [(g[0], g) for g in groups.values()]


def _where_all(group: list[Finding]) -> str:
    if len(group) == 1:
        return _where(group[0])
    files = list(dict.fromkeys(f.file for f in group))
    return f"{len(group)} places, e.g. " + ", ".join(files[:3]) + (" ..." if len(files) > 3 else "")


def _title_all(group: list[Finding]) -> str:
    return group[0].title if len({f.title for f in group}) == 1 else f"{group[0].title}, and {len(group) - 1} similar"


def _count(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def write(review: Review, passed: bool, reasons: list[str], profile, fail_at: Severity) -> str:
    fs = review.findings
    gate_fs = [f for f in fs if f.tool != "ai-review"]
    must = [f for f in gate_fs if f.severity >= fail_at]
    should = [f for f in gate_fs if f.severity < fail_at and f.severity >= Severity.MED]
    minor = [f for f in gate_fs if f.severity < Severity.MED]
    ai_only = [f for f in fs if f.tool == "ai-review"]
    strengths = [s for r in review.results for s in r.strengths]
    improvements = [s for r in review.results for s in r.improvements]
    inventory = [d for r in review.results for d in r.inventory]
    found_cats = {f.category for f in gate_fs} | {f.rule_id for f in gate_fs}

    name = (profile.name if profile and profile.present and profile.name else review.target)
    out = [f"# Code review summary: {name}", "",
           f"**Code reviewed:** {review.source or review.target}", "",
           f"Reviewed {review.started}" + (f", version {review.commit}. " if not review.commit.startswith("not available")
                                            else " (uploaded code, no version history). ")
           + (f"Project stage: **{profile.stage}**, {'internet-facing' if profile.internet_facing else 'internal'}."
              if profile and profile.present else "No project profile, so only the default checks ran."), ""]

    # 1. Verdict in plain words
    out += ["## The result", ""]
    counts = {s.name: sum(f.severity == s for f in gate_fs) for s in Severity}
    v = report.verdict(passed, reasons, counts, fail_at)
    out.append(f"**{v['title']}.** {v['line']}")
    kinds = report.groups(gate_fs, fail_at)
    if kinds:
        out += ["", "What they are: " + "; ".join(f"{n} {name}" for n, name in kinds) + "."]
    if passed:
        out += ["", f"{_count(len(should), 'issue')} should still be fixed soon and "
                    f"{_count(len(minor), 'smaller issue')} are worth fixing."]
    false_alarms = [(f, e) for f, e in review.accepted if e.get("kind") == "false-alarm"]
    if false_alarms:
        out += ["", f"{_count(len(false_alarms), 'finding')} accepted as false alarms by "
                    f"{', '.join(sorted({e['owner'] for _, e in false_alarms}))} and left out of the result:"]
        out += [f"- {f.title} ({f.file}): {e['reason']}" for f, e in false_alarms]
    out.append("")
    if ai_only:
        out += [f"The AI review also raised {_count(len(ai_only), 'possible issue')} for a person to confirm. "
                "These do not affect the result.", ""]

    # 2. Must fix
    out += ["## What must be fixed", ""]
    if must:
        out += ["| # | Problem | Where | Why it matters |", "|---|---|---|---|"]
        for i, (f, group) in enumerate(_grouped(must), 1):
            out.append(f"| {i} | {_title_all(group)} | {_where_all(group)} | {THREATS.get(f.category, f.why)} |")
        out += ["", "The technical report gives the code involved and the fix for each one."]
    else:
        out.append("Nothing.")
    out.append("")

    # 3. Threats
    out += ["## Threats and security concerns", ""]
    by_cat: dict[str, list[Finding]] = defaultdict(list)
    for f in fs:
        if f.severity >= Severity.MED:
            by_cat[f.category].append(f)
    if by_cat:
        for cat, items in sorted(by_cat.items(), key=lambda kv: -max(x.severity for x in kv[1])):
            worst = max(x.severity for x in items)
            out.append(f"- **{THREATS.get(cat, cat)}** {_count(len(items), 'finding')}, worst: {worst.name}.")
    else:
        out.append("No threats found at medium level or above.")
    out.append("")

    # 4. Should fix / check
    out += ["## What should be fixed or checked", ""]
    if should or minor:
        for f, group in _grouped(should):
            out.append(f"- {PLAIN_SEVERITY[f.severity]}: {_title_all(group)} ({_where_all(group)}).")
        if minor:
            out.append(f"- {_count(len(minor), 'smaller issue')} worth fixing are listed in the technical report.")
    needs_human = [f for f in fs if f.ai_note and f.ai_note["verdict"] == "needs_human"]
    maybe_false = [f for f in fs if f.ai_note and f.ai_note["verdict"] == "likely_false_positive"]
    for f in needs_human:
        out.append(f"- A person needs to check: {f.title} ({_where(f)}). {f.ai_note['explanation']}")
    if maybe_false:
        out.append(f"- The AI review thinks {_count(len(maybe_false), 'finding')} may be false alarms. "
                   "Each stays open until a person agrees.")
    for f in ai_only:
        out.append(f"- To confirm (raised by the AI review): {f.title.removeprefix('AI suggestion: ')} ({_where(f)}).")
    if not (should or minor or needs_human or maybe_false or ai_only):
        out.append("Nothing.")
    out.append("")

    # 5. What was checked
    out += ["## What was checked", "", "| Check | Result |", "|---|---|"]
    every = [f for x in review.results for f in x.findings]
    for r in review.results:
        label = CHECK_NAMES.get(r.name, r.covers)
        if r.status == Status.RAN:
            # A finding merged into another tool's report (tool "trivy+pip-audit") still counts for every tool that
            # found it: a check that found issues must never read "Passed: nothing found".
            mine = r.findings + [f for f in every if r.name in f.tool.split("+")[1:]]
            n = sum(1 for f in mine if f.severity >= Severity.MED)
            res = "Passed: nothing found" if not mine else (
                f"{_count(n, 'issue')} found" if n else f"Passed ({_count(len(mine), 'minor note')})")
            if len(mine) > len(r.findings):
                res += " (listed with Trivy's report of the same libraries)"
            if r.name in ("strengths", "data-flows"):
                res = r.detail
            if r.name == "consistency-check":
                res = "Passed: " + r.detail
        elif r.name == "consistency-check" and r.status == Status.FAILED:
            res = "**The two runs differ.** " + r.detail
        elif r.status == Status.FAILED:
            res = "**Could not complete.** This area is not covered by this review."
        else:
            res = f"Not run: {r.detail}"
        out.append(f"| {label} | {res} |")
    out.append("")

    # 6. What worked well
    if review.profile_effects:
        out += ["## How this project's profile shaped the review", "",
                "These settings come from the project profile and changed what was checked or how serious it is:", ""]
        out += [f"- {e}." for e in review.profile_effects]
        out.append("")
    out += ["## What is working well", ""]
    good = [s for s in strengths if not (CONTRADICTED_BY.get(s["area"], set()) & found_cats)]
    partly = [s for s in strengths if CONTRADICTED_BY.get(s["area"], set()) & found_cats]
    # Same counting as "What was checked": a finding merged into another tool's report still counts for every tool
    # that found it, so pip-audit is never called clean when its findings are listed under Trivy's. The consistency
    # check is not a search for issues, and is reported in the table above.
    clean_checks = [CHECK_NAMES.get(r.name, r.covers) for r in review.results
                    if r.status == Status.RAN and not r.findings
                    and not any(r.name in f.tool.split("+")[1:] for f in every)
                    and r.name not in ("strengths", "data-flows", "consistency-check")]
    for s in good:
        out.append(f"- {s['detail']}")
    for s in partly:
        out.append(f"- {s['detail']} But not everywhere: see the findings above.")
    for c in clean_checks:
        out.append(f"- Nothing found for: {c.lower()}.")
    if not (good or partly or clean_checks):
        out.append("No protective practices were recognised. That does not mean there are none.")
    out.append("")

    # 7. Improve even if passed
    out += ["## Worth improving, even if the review passed", ""]
    out += [f"- **{s['area']}:** {s['detail']}" for s in improvements] or ["No further suggestions."]
    out.append("")

    # 8. Where data goes
    out += ["## Where the project sends data", ""]
    services = [d for d in inventory if d["kind"] != "Other external host"]
    others = [d["service"] for d in inventory if d["kind"] == "Other external host"]
    if services:
        out += [f"- {d['service']} ({d['kind'].lower()})" for d in services]
        out += ["", "Each needs a written contract (POPIA s21) and, if outside South Africa, a transfer basis (s72)."]
    else:
        out.append("No known outside services were found in the code.")
    if others:
        out += ["", "Other addresses mentioned in the code (often links or downloads; check whether any of them receive "
                "data): " + ", ".join(others) + "."]
    out.append("")

    # 9. Compliance and people checks
    out += ["## Compliance", ""]
    if profile and profile.present:
        out += ["Regulations that apply to this project, from its profile: " + "; ".join(profile.applicable_regulations()) + ".", ""]
    hit_lines = []
    for c, (label, title) in CLAUSES.items():
        n = len(standards.findings_for(c, gate_fs))
        if n:
            hit_lines.append(f"- {label} ({title}): {_count(n, 'related finding')}.")
    out += hit_lines or ["- No findings relate to the clauses the automated checks cover."]
    out += ["", "### ISO standards", ""]
    cov = standards.coverage(review)
    for std, name in standards.STANDARD_NAMES.items():
        rows = [c for c in cov if c["standard"] == std]
        auto = [c for c in rows if c["treatment"] == standards.AUTOMATED and c["status"] != "not-applicable"]
        na = sum(1 for c in rows if c["status"] == "not-applicable")
        bad = [c for c in auto if c["status"] in ("issues", "gap")]
        ev = sum(1 for c in rows if c["status"] == "evidence")
        ppl = sum(1 for c in rows if c["status"] == "notification")
        line = (f"- **{name}** ({len(rows)} clauses and controls): {len(auto)} checked in the code"
                + (f", of which {len(bad)} need attention" if bad else ", all clear")
                + (f"; {na} not applicable to this project" if na else "")
                + f"; {ev} supported by this review's records; {ppl} are organisational duties (notifications below, never passed or failed).")
        out.append(line)
        for c in bad:
            what = f"{c['findings']} related finding{'s' if c['findings'] != 1 else ''}" if c["status"] == "issues" \
                else "a required practice is missing"
            out.append(f"    - {c['id']} {c['title']}: {what}.")
    out += ["", "The technical report lists every clause and control with how it is covered."]
    out += ["", "**Notifications** (organisational duties: not part of this review's result, never passed or failed). "
            "Someone at TForge needs to make sure that:", ""]
    out += [f"- {ref}: {text}" for ref, text in ORGANISATIONAL]
    out.append("")

    # 10. Limits
    out += ["## What this review could not do", "",
            "- It read the code. It did not attack or test the running system.",
            "- Passing is not ISO 42001 certification or proof of POPIA compliance.",
            "- Business rules (for example, whether a user can see another customer's records through the app's "
            "own logic) need a person or a penetration test."]
    out += [f"- {r.name} did not run ({r.detail}), so its area is not covered." for r in review.results
            if r.status == Status.FAILED and "is not installed" in (r.detail or "")]
    from .benchmark import summary_line
    out.append(f"- How accurate the code-pattern checks are: {summary_line()}")
    cov = review.coverage or {}
    gaps = [r for r in cov.get("languages", []) if r["gap"]]
    if gaps:
        out.append("- No code-pattern rules exist yet for " + ", ".join(f"{r['language']} ({r['files']} files)" for r in gaps)
                   + ": only secrets and outside services were checked there.")
    if cov.get("limits"):
        out.append(f"- In {len(cov['limits'])} large or complex file(s) the deeper analysis stopped at its time limit "
                   "(simpler checks still ran). They are listed in the technical report and do not change the counts.")
    if profile is not None:
        out += [f"- {p}" for p in profile.problems]
    out.append("")
    return "\n".join(out)
