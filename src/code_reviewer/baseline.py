"""Accepted findings (exceptions). Each needs a reason, an owner and an expiry date: nothing is accepted forever."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from .models import Finding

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
    open_, ok = [], []
    for f in findings:
        (ok.append((f, accepted[f.fingerprint])) if f.fingerprint in accepted else open_.append(f))
    return open_, ok


EXCLUDE_FILE = ".code-reviewer-exclude"


def load_excludes(root: Path) -> list[str]:
    """Paths whose findings are dropped, e.g. deliberately insecure test fixtures. Always listed in the report."""
    path = root / EXCLUDE_FILE
    if not path.exists():
        return []
    return [l.strip().removeprefix("./") for l in path.read_text().splitlines() if l.strip() and not l.startswith("#")]
