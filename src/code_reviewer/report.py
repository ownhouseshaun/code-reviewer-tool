"""Report writers: Markdown (the manager's layout), HTML, JSON and SARIF."""

from __future__ import annotations

import html
import json
from pathlib import Path

from . import __version__
from .models import Finding, Review, Severity, Status
from .fixes import FIX_EXAMPLES, language_of
from . import standards
from .regulations import CLAUSES, ORGANISATIONAL, clauses_for

# Bump when report.json changes shape in a way readers must notice.
SCHEMA_VERSION = 1

# Scanners the review cannot pass without: no coverage means no verdict.
REQUIRED_SCANNERS = {"secrets", "semgrep"}


def _verdict_for(review: Review, passed: bool, reasons: list[str], fail_at: Severity) -> dict:
    counts = {s.name: sum(f.severity == s for f in review.findings if f.tool != "ai-review") for s in Severity}
    return verdict(passed, reasons, counts, fail_at)


def gate(review: Review, fail_at: Severity) -> tuple[bool, list[str]]:
    reasons = []
    # AI suggestions are advisory: the AI can never pass or fail a project on its own.
    blocking = [f for f in review.findings if f.severity >= fail_at and f.tool != "ai-review"]
    if blocking:
        reasons.append(f"{len(blocking)} open finding(s) at {fail_at.name} or above")
    for r in review.results:
        if r.status == Status.FAILED:
            reasons.append(f"scanner `{r.name}` failed: {r.detail}")
        if r.name in REQUIRED_SCANNERS and r.status != Status.RAN:
            reasons.append(f"required scanner `{r.name}` did not run: {r.detail}")
    return not reasons, reasons


# What a group of release-stopping findings is, in a few plain words (for the result line and the app).
GROUP_NAMES = {
    "dependencies": "outdated libraries with known vulnerabilities", "secrets": "passwords or keys in the code",
    "ai-provider": "AI use to record or check", "data-egress": "data sent to outside services",
    "injection": "code an attacker could abuse",
    "authorization": "missing login or permission checks", "authentication": "login weaknesses",
    "privacy": "personal information handling", "cryptography": "weak encryption or randomness",
    "transport": "connections without certificate checks", "configuration": "unsafe settings",
    "ai-risk": "AI safety weaknesses", "licensing": "licence problems", "quality": "code quality",
}
VERDICTS = {  # key: (title, colour used by the apps)
    "ready": ("Ready to release", "pass"), "attention": ("Not ready yet", "warn"),
    "blocked": ("Blocked", "fail"), "incomplete": ("Incomplete", "warn"),
}


def verdict(passed: bool, reasons: list[str], counts: dict[str, int], fail_at: Severity) -> dict:
    """The result in words people read correctly. The gate itself (what stops a release) is unchanged:
    only BLOCKERs are 'Blocked'; HIGH issues alone are 'Not ready yet' (fix them or give each an owner)."""
    stopping = sum(n for k, n in counts.items() if Severity[k] >= fail_at)
    critical = counts.get("BLOCKER", 0)
    if any("consistency-check" in r for r in reasons):
        key = "incomplete"
        line = ("The review ran twice on the same code and the two results differ, so neither can be trusted on its "
                "own. Every finding from both runs is listed; run the review again and report the difference." + (
                    f" It found {stopping} issue(s) at {fail_at.name} or above." if stopping else ""))
    elif any("scanner" in r for r in reasons):
        key = "incomplete"
        line = "Some checks could not run, so the review cannot vouch for those areas." + (
            f" It also found {stopping} issue(s) at {fail_at.name} or above." if stopping else "")
    elif critical:
        key = "blocked"
        rest = stopping - critical
        line = (f"{critical} critical issue(s) must be fixed before this can be released"
                + (f", and {rest} more need fixing or an owner and due date." if rest else "."))
    elif not passed:
        key = "attention"
        line = (f"{stopping} issue(s) at {fail_at.name} or above need fixing, or recording as known issues with an "
                "owner and due date, before release. Nothing critical was found.")
    else:
        key = "ready"
        line = "No problem serious enough to stop a release was found."
    title, colour = VERDICTS[key]
    return {"key": key, "title": title, "colour": colour, "line": line}


# Only these findings mean "the profile did not approve it". Other AI and data-sharing findings (several AI
# providers, undeclared AI use, a broker) are reported even when the approved lists are empty.
UNAPPROVED = {"PROFILE-UNAPPROVED-AI-PROVIDER": "AI providers or models the profile has not approved",
              "PROFILE-UNAPPROVED-MODEL": "AI providers or models the profile has not approved",
              "PROFILE-UNAPPROVED-SERVICE": "outside services the profile has not approved",
              "PROFILE-AI-UNDECLARED": "AI use the profile does not declare"}


def _group_name(f) -> str:
    return UNAPPROVED.get(f.rule_id) or GROUP_NAMES.get(f.category, "other issues")


def groups(findings: list, fail_at: Severity) -> list[tuple[int, str]]:
    """Release-stopping findings counted by kind, largest first: 'what are these issues?' in one line."""
    tally: dict[str, int] = {}
    for f in findings:
        if f.severity >= fail_at and f.tool != "ai-review":
            name = _group_name(f)
            tally[name] = tally.get(name, 0) + 1
    return sorted(((n, name) for name, n in tally.items()), reverse=True)


def _sev_counts(findings: list[Finding]) -> str:
    return " · ".join(f"{s.name} {sum(f.severity == s for f in findings)}" for s in sorted(Severity, reverse=True))


def markdown(review: Review, fail_at: Severity, policies_dir: Path | None, baseline_notes: list[str]) -> str:
    passed, reasons = gate(review, fail_at)
    fs = review.findings
    out = [
        f"# Technical review: {review.target}",
        "",
        f"**Code reviewed:** {review.source or review.target}", "",
        f"**Commit:** {review.commit} · **Run:** {review.started} · **code-reviewer** {__version__} · "
        f"**Gate:** fails at {fail_at.name} or above",
        "",
        "## 1. Verdict",
        "",
        f"**{_verdict_for(review, passed, reasons, fail_at)['title']}.** {_sev_counts(fs)}"
        + (f" · {len(review.accepted)} accepted exception(s)" if review.accepted else ""),
        "",
    ]
    out += [f"- {r}" for r in reasons]
    out += ["", "### Fix order", ""]
    top = [f for f in fs if f.severity >= Severity.HIGH][:10]
    if top:
        out += ["| # | Severity | Finding | Where |", "|---|---|---|---|"]
        for i, f in enumerate(top, 1):
            out.append(f"| {i} | {f.severity.name} | {f.title} | `{_where(f)}` |")
    else:
        out.append("Nothing at HIGH or above.")

    out += ["", "## 2. Findings", ""]
    n = 0
    for sev in sorted(Severity, reverse=True):
        group = [f for f in fs if f.severity == sev]
        if not group:
            continue
        for f in group:
            n += 1
            regs = ", ".join(CLAUSES[c][0] for c in clauses_for(f) if c in CLAUSES)
            out += [f"### 2.{n} [{sev.name}] {f.title}", "",
                    f"`{_where(f)}` · {f.tool} · `{f.rule_id}` · {f.category}" + (f" · {regs}" if regs else ""), ""]
            lang = language_of(f.file)
            if f.context:
                out += [f"```{lang}", f.context, "```", ""]
            elif f.evidence:
                out += [f"```{lang}", f.evidence, "```", ""]
            if f.why:
                out += [f"**What it means.** {f.why}", ""]
            if f.ai_note:
                label = {"confirmed": "AI review: confirmed", "likely_false_positive":
                         "AI review: likely a false alarm (a person must decide; the finding stays open)",
                         "needs_human": "AI review: needs a person to check"}[f.ai_note["verdict"]]
                out += [f"**{label}.** {f.ai_note['explanation']}", ""]
                if f.ai_note.get("fix") and f.ai_note["verdict"] != "likely_false_positive":
                    out += [f"**AI-suggested fix.** {f.ai_note['fix']}", ""]
                    if f.ai_note.get("fix_code"):
                        out += [f"```{lang}", f.ai_note["fix_code"], "```", ""]
            if f.tool == "ai-review":
                out += ["*Raised by the AI review only. Advisory: it does not affect the result until a person confirms it.*", ""]
            if f.fix:
                out += [f"**Fix.** {f.fix}", ""]
            if f.rule_id in FIX_EXAMPLES:
                ex_lang, ex = FIX_EXAMPLES[f.rule_id]
                out += ["**Example of the fix:**", "", f"```{ex_lang}", ex, "```", ""]
    if not fs:
        out.append("No open findings.")

    out += ["", "## 3. What was checked", "", "| Check | Covers | Status | Notes |", "|---|---|---|---|"]
    for r in review.results:
        out.append(f"| {r.name} | {r.covers} | **{r.status}** | {r.detail or f'{len(r.findings)} finding(s)'} |")

    out += coverage_markdown(review)

    inventory = [d for r in review.results for d in r.inventory]
    if review.profile_effects:
        out += ["", "### How the project profile shaped this review", ""] + [f"- {e}" for e in review.profile_effects]
    out += ["", "## 4. Where data goes", ""]
    if inventory:
        out += ["Every outside service the code talks to. Each needs a contract (POPIA s21) and, if outside "
                "South Africa, a transfer basis (s72).", "",
                "| Service | Kind | Found as | Files |", "|---|---|---|---|"]
        for d in inventory:
            out.append(f"| {d['service']} | {d['kind']} | {', '.join(d['evidence'])} | {', '.join(d['files'])} |")
    else:
        out.append("No outside services found in the code.")

    routes = [x for r in review.results for x in r.routes]
    if routes:
        out += ["", "### Routes and how they are protected", "",
                "Every route found, and what requires a login on it. \"public by name\" means the route's name says it "
                "is meant to be open (login, password reset, health); check that it really should be.", "",
                "| Method | Route | Login | Role checked | Where |", "|---|---|---|---|---|"]
        out += [f"| {x['method']} | `{x['path']}` | {x['login']} | {'yes' if x['role'] else '-'} | "
                f"{x['file']}:{x['line']} |" for x in routes]

    out += ["", "## 5. Compliance summary", "",
            "Automated checks only. \"No issues found\" means these checks found nothing, not that the "
            "clause is met.", "",
            "| Clause | Title | Result |", "|---|---|---|"]
    gate_fs = [f for f in fs if f.tool != "ai-review"]
    switched_on = " ".join(review.profile_effects)
    for code, (label, title) in CLAUSES.items():
        found = standards.findings_for(code, gate_fs)
        # GDPR and PCI DSS rows appear only when the profile switches them on (EU users, card payments).
        if not found and ((code.startswith("GDPR-") and "GDPR" not in switched_on) or
                          (code.startswith("PCI-") and "Card payments" not in switched_on)):
            continue
        if found:
            worst = max(f.severity for f in found)
            res = f"**{len(found)} finding(s)**, worst {worst.name}"
        else:
            res = "No issues found by automated checks"
        out.append(f"| {label} | {title} | {res} |")

    out += ["", "### Standards coverage: every clause and control", "",
            "Each clause and Annex A control of the three ISO standards, with how this review covers it. "
            "**issues**: findings mapped to it. **clear**: checked, nothing found. **gap**: a required practice is "
            "missing. **not applicable**: the project does not have what it covers (e.g. AI logging in a project "
            "without AI). **evidence**: this review supports it; people own the process. **notification**: an organisational duty outside what a code "
            "review can verify.", ""]
    cov = standards.coverage(review)
    for std, name in standards.STANDARD_NAMES.items():
        rows = [c for c in cov if c["standard"] == std]
        tally = {k: sum(1 for c in rows if c["status"] == k)
                 for k in ("issues", "gap", "clear", "not-applicable", "evidence", "notification")}
        na = f"{tally['not-applicable']} not applicable to this project, " if tally["not-applicable"] else ""
        out += [f"#### {name}", "",
                f"{len(rows)} items: {tally['issues']} with issues, {tally['gap']} gaps, {tally['clear']} checked and clear, {na}"
                f"{tally['evidence']} supported by evidence, {tally['notification']} notifications (organisational duties, never passed or failed).", "",
                "| Ref | Title | Result | How it is covered |", "|---|---|---|---|"]
        for c in rows:
            res = {"issues": f"**issues ({c['findings']}, worst {c['worst']})**", "gap": "**gap**",
                   "not-applicable": "not applicable"}.get(c["status"], c["status"])
            out.append(f"| {c['id']} | {c['title']} | {res} | {c['how']} |")
        out.append("")

    out += ["", "### Notifications: what a code review cannot check", "",
            "Notifications: organisational duties that need people and documents. They are not part of the code "
            "review's result: never passed or failed. Listed on every report as a reminder.", ""]
    out += [f"- **Notification · {ref}:** {text}" for ref, text in ORGANISATIONAL]

    from .policy_register import rows as register_rows
    out += ["", "## 6. Policies and documents applied", "",
            "Every document the reviewer has been given, the version used (fingerprint) and how this review applies "
            "it. Nothing given to the tool is silently ignored.", "",
            "| Document | Status | How it is applied | File | Fingerprint |", "|---|---|---|---|---|"]
    for r in register_rows(policies_dir):
        out.append(f"| {r['document']} | **{r['status']}** | {r['how']} | {r['file']} | {r['sha256']} |")
    out.append("")

    if review.accepted or baseline_notes:
        out += ["", "## 7. Accepted exceptions and exclusions", ""]
        for f, e in review.accepted:
            kind = "Accepted as a false alarm" if e.get("kind") == "false-alarm" else "Known issue"
            out.append(f"- **{kind}:** [{f.severity.name}] {f.title} (`{_where(f)}`): {e['reason']} "
                       f"Owner: {e['owner']}, expires {e['expires']}.")
        out += [f"- {p}" for p in baseline_notes]

    out += [
        "", "## What this review did not do", "",
        "- It read the code only. It did not test any live system.",
        "- A pass is not ISO 42001 certification or proof of POPIA compliance. Policies, risk assessments "
        "and contracts still need people.",
        "- Scanners marked NOT RUN or NOT CHECKED gave no assurance at all.",
        "",
    ]
    return "\n".join(out)


def coverage_markdown(review: Review) -> list[str]:
    """What each check could and could not analyse. Limits are listed here, never counted as issues."""
    cov = review.coverage or {}
    if not cov:
        return []
    from .benchmark import summary_line
    out = ["", "### Coverage: what was analysed", "", f"**{summary_line()}**", ""]
    if cov.get("languages"):
        out += ["| Language | Files | Checked by | Gap |", "|---|---|---|---|"]
        out += [f"| {r['language']} | {r['files']:,} | {', '.join(r['checked_by'])} | {r['gap'] or 'none'} |"
                for r in cov["languages"]]
    if cov.get("limits"):
        out += ["", f"**Analysis limits ({len(cov['limits'])}).** These depend on file size and how busy the machine "
                "was, so they are listed here and never change the counts:", ""]
        out += [f"- {c}" for c in cov["limits"][:60]]
        if len(cov["limits"]) > 60:
            out.append(f"- ... and {len(cov['limits']) - 60} more (see review.json)")
    if cov.get("left_out"):
        out += ["", "**Left out of the review:**", ""] + [f"- {x}" for x in cov["left_out"]]
    return out


def _where(f: Finding) -> str:
    return f"{f.file}:{f.line}" if f.line else f.file


def to_json(review: Review, fail_at: Severity) -> str:
    passed, reasons = gate(review, fail_at)
    return json.dumps({
        "schema_version": SCHEMA_VERSION, "tool": "code-reviewer", "version": __version__, "target": review.target, "source": review.source,
        "commit": review.commit,
        "started": review.started, "passed": passed, "gate_reasons": reasons, "fail_at": fail_at.name,
        "scanners": [{"name": r.name, "status": r.status, "detail": r.detail, "findings": len(r.findings)}
                     for r in review.results],
        "findings": [{**f.to_dict(), "clauses": clauses_for(f)} for f in review.findings],
        "data_destinations": [d for r in review.results for d in r.inventory],
        "routes": [x for r in review.results for x in r.routes],
        "profile_effects": review.profile_effects,
        "coverage": review.coverage,
        "standards_coverage": standards.coverage(review),
        "accepted": [{**f.to_dict(), "exception": e} for f, e in review.accepted],
    }, indent=2)


def to_sarif(review: Review) -> str:
    level = {Severity.BLOCKER: "error", Severity.HIGH: "error", Severity.MED: "warning", Severity.LOW: "note"}
    rules = {f.rule_id: f for f in review.findings}
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "code-reviewer", "version": __version__, "rules": [
                {"id": rid, "shortDescription": {"text": f.title[:200]},
                 "help": {"text": f"{f.why}\n\nFix: {f.fix}".strip()}} for rid, f in rules.items()]}},
            "results": [{
                "ruleId": f.rule_id, "level": level[f.severity],
                "message": {"text": f"[{f.severity.name}] {f.title}"},
                "partialFingerprints": {"codeReviewer/v1": f.fingerprint},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    **({"region": {"startLine": f.line}} if f.line else {})}}],
            } for f in review.findings],
        }],
    }, indent=2)


def to_html(md: str, title: str) -> str:
    """Small Markdown-to-HTML step so the report needs no extra dependency."""
    lines, body, in_code, in_table, in_list = md.splitlines(), [], False, False, False
    def inline(s: str) -> str:
        import re
        s = html.escape(s)
        s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
        return re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    for line in lines:
        if line.startswith("```"):
            body.append("</code></pre>" if in_code else f"<pre><code class='lang-{html.escape(line[3:].strip())}'>")
            in_code = not in_code
            continue
        if in_code:
            body.append(html.escape(line) + "\n")  # keep line breaks inside code blocks
            continue
        if in_table and not line.startswith("|"):
            body.append("</table>"); in_table = False
        if in_list and not line.startswith("- "):
            body.append("</ul>"); in_list = False
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if set("".join(cells)) <= set("-"):
                continue
            tag = "th" if not in_table else "td"
            if not in_table:
                body.append("<table>"); in_table = True
            body.append("<tr>" + "".join(f"<{tag}>{inline(c)}</{tag}>" for c in cells) + "</tr>")
        elif line.startswith("#"):
            lvl = len(line) - len(line.lstrip("#"))
            body.append(f"<h{lvl}>{inline(line[lvl:].strip())}</h{lvl}>")
        elif line.startswith("- "):
            if not in_list:
                body.append("<ul>"); in_list = True
            if line.startswith("- [ ] "):
                body.append(f"<li>&#9744; {inline(line[6:])}</li>")
            else:
                body.append(f"<li>{inline(line[2:])}</li>")
        elif line.strip():
            body.append(f"<p>{inline(line)}</p>")
    if in_table: body.append("</table>")
    if in_list: body.append("</ul>")
    css = ("body{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 16px;color:#1d1d1f;background:#fff}"
           "table{border-collapse:collapse;width:100%;margin:1rem 0}td,th{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}"
           "th{background:#f3f3f3}pre{background:#f6f6f6;padding:10px;overflow-x:auto}code{background:#f0f0f0;padding:0 3px}"
           "@media (prefers-color-scheme:dark){body{background:#151515;color:#e6e6e6}th{background:#262626}pre,code{background:#222}td,th{border-color:#444}}")
    return (f"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{html.escape(title)}</title><style>{css}</style></head><body>{''.join(body)}</body></html>")
