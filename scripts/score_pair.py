"""Score a review of a test application's bad version against its answer key.

    python scripts/score_pair.py tests/fixtures/claims_portal/expected-bad.json review.json

Each planted flaw lists what must be reported: a rule (regular expression on the rule ID), the file, the line (within
2 lines), and the lowest acceptable severity. A flaw counts as caught only when every part of it is reported at that
severity or higher. Exit status 0 means every flaw was caught.
"""
from __future__ import annotations

import json
import re
import sys

RANK = {"LOW": 1, "MED": 2, "HIGH": 3, "BLOCKER": 4}


def matches(need: dict, f: dict) -> bool:
    if not re.search(need["rule"], f["rule_id"]):
        return False
    if "file" in need and f["file"] != need["file"]:
        return False
    if "line" in need and (f.get("line") is None or abs(f["line"] - need["line"]) > 2):
        return False
    return True


def score(expected: dict, review: dict) -> tuple[list[str], list[str]]:
    findings = review["findings"]
    caught, problems = [], []
    for flaw in expected["flaws"]:
        issues = []
        for need in flaw["need"]:
            hits = [f for f in findings if matches(need, f)]
            where = f"{need.get('file', '(project)')}{':' + str(need['line']) if 'line' in need else ''} {need['rule']}"
            if not hits:
                issues.append(f"missing: {where}")
            elif max(RANK[f["severity"]] for f in hits) < RANK[need["min"]]:
                issues.append(f"too low: {where} reported {max(hits, key=lambda f: RANK[f['severity']])['severity']}, "
                              f"needs {need['min']}")
            elif "count" in need and len(hits) != need["count"]:
                issues.append(f"counted {len(hits)} times: {where}")
        if issues:
            problems.append(f"#{flaw['n']} {flaw['flaw']}: " + "; ".join(issues))
        else:
            caught.append(f"#{flaw['n']}")
    return caught, problems


def main(argv: list[str]) -> int:
    expected = json.load(open(argv[0]))
    review = json.load(open(argv[1]))
    caught, problems = score(expected, review)
    total = len(expected["flaws"])
    print(f"{expected['pair']}: {len(caught)} of {total} caught at the right severity or higher")
    for p in problems:
        print("  " + p)
    return 0 if len(caught) == total else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
