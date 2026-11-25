"""Accepted findings (exceptions). Each needs a reason, an owner and an expiry date: nothing is accepted forever."""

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
    """BLOCKERs are never parked: an entry for one is ignored and the finding stays open."""
    open_, ok = [], []
    for f in findings:
        if f.fingerprint in accepted and f.severity != Severity.BLOCKER:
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
