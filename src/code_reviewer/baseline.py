"""Accepted findings (exceptions). Each needs a reason, an owner and an expiry date: nothing is accepted forever.

Two kinds. A known issue (the default) is a real problem that will be fixed later; BLOCKERs can never be parked
this way. A false alarm ("kind": "false-alarm") is a finding a person has checked and found is not a real problem,
for example a made-up key in an old test file kept in git history. It can cover any severity, but it must say why
in "reason", and every accepted false alarm is listed in both reports, so nothing is hidden."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from .models import Finding, Severity

BASELINE_FILE = ".code-reviewer-baseline.json"
REQUIRED = ("fingerprint", "rule_id", "reason", "owner", "expires")


def load(root: Path) -> tuple[dict[str, dict], list[str]]:
    path = root / BASELINE_FILE
    if not path.exists():
        return {}, []
    entries, problems = {}, []
    for i, e in enumerate(json.loads(path.read_text()).get("accepted", [])):
        missing = [k for k in REQUIRED if not e.get(k)]
        if missing:
            problems.append(f"entry {i} ignored: missing {', '.join(missing)}")
            continue
        if e.get("kind", "known-issue") not in ("known-issue", "false-alarm"):
            problems.append(f"entry {i} ignored: kind must be known-issue or false-alarm")
            continue
        try:
            if date.fromisoformat(e["expires"]) < date.today():
                problems.append(f"entry {i} ({e['rule_id']}) expired on {e['expires']}")
                continue
        except ValueError:
            problems.append(f"entry {i} ignored: bad expires date {e['expires']!r}")
            continue
        entries[e["fingerprint"]] = e
    return entries, problems


def split(findings: list[Finding], accepted: dict[str, dict]):
    """BLOCKERs are never parked as known issues: such an entry is ignored and the finding stays open. A checked
    false alarm can cover any severity; it is listed in both reports."""
    open_, ok = [], []
    for f in findings:
        e = accepted.get(f.fingerprint)
        if e and e.get("rule_id") == f.rule_id and (f.severity != Severity.BLOCKER or e.get("kind") == "false-alarm"):
            ok.append((f, accepted[f.fingerprint]))
        else:
            open_.append(f)
    return open_, ok


def draft_known_issues(review, fail_at: Severity) -> str | None:
    """For existing projects: the open problems, ready for an owner and due date to be filled in."""
    items = [{"fingerprint": f.fingerprint, "rule_id": f.rule_id, "title": f.title, "file": f.file,
              "severity": f.severity.name, "reason": "", "owner": "", "expires": ""}
             for f in review.findings if f.severity >= fail_at and f.severity != Severity.BLOCKER
             and f.tool != "ai-review"]
    if not items:
        return None
    return json.dumps({
        "_instructions": "Known problems in an existing project. For each one you will fix later, fill in owner, "
                         "reason (the plan) and expires (the due date, YYYY-MM-DD), then save this file as "
                         f"{BASELINE_FILE} in the project. Entries left blank are ignored. BLOCKERs are not listed: "
                         "they must be fixed.",
        "accepted": items}, indent=2)


EXCLUDE_FILE = ".code-reviewer-exclude"


def load_excludes(root: Path) -> list[str]:
    """Paths whose findings are dropped, e.g. deliberately insecure test fixtures. Always listed in the report."""
    path = root / EXCLUDE_FILE
    if not path.exists():
        return []
    return [l.strip().removeprefix("./") for l in path.read_text().splitlines() if l.strip() and not l.startswith("#")]
