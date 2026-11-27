"""How accurate the TForge code-pattern rules are, measured rather than claimed.

Two sets of code, kept in tests/fixtures:
- vulnerable_app: one or more planted flaws for every rule. A rule that does not fire there is a MISS.
- safe_app: a safe "twin" of every rule (code that looks like the risky pattern but is not). Any finding there
  is a FALSE ALARM.

`python -m code_reviewer.benchmark --write` measures and saves the result to rules/benchmark.json, which ships with
the tool and is shown in every report. A test fails if the saved result is out of date or below 100% / 0.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from . import __version__
from .scanners.base import run, tool_cmd

RULES_DIR = Path(__file__).resolve().parent / "rules" / "semgrep"
RESULT_FILE = Path(__file__).resolve().parent / "rules" / "benchmark.json"
FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


def rule_ids() -> list[str]:
    return sorted({m for f in RULES_DIR.glob("*.yml") for m in re.findall(r"id: (TF-[A-Z0-9-]+)", f.read_text())})


def _fired(folder: Path) -> list[dict]:
    # Files are passed one by one: given a folder, Semgrep silently skips anything under tests/ and reports 0.
    files = sorted(str(p) for p in folder.rglob("*") if p.is_file())
    if not files:
        raise RuntimeError(f"benchmark set missing: {folder}")
    proc = run([*tool_cmd("semgrep"), "scan", "--json", "--metrics", "off", "--disable-version-check", "--quiet",
                "--no-git-ignore", "--config", str(RULES_DIR), *files], folder.parent, timeout=600)
    data = json.loads(proc.stdout or "{}")
    if not data.get("paths", {}).get("scanned"):
        raise RuntimeError(f"Semgrep scanned nothing in {folder}: the benchmark would be meaningless")
    return [{"rule": r["check_id"].split(".")[-1], "file": Path(r["path"]).name, "line": r["start"]["line"]}
            for r in data.get("results", [])]


def measure() -> dict:
    rules = rule_ids()
    caught_ids = {r["rule"] for r in _fired(FIXTURES / "vulnerable_app")}
    false_alarms = _fired(FIXTURES / "safe_app")
    missed = [r for r in rules if r not in caught_ids]
    return {"version": __version__, "rules": len(rules), "caught": len(rules) - len(missed), "missed": missed,
            "safe_twins_checked": len(rules), "false_alarms": len(false_alarms), "false_alarm_details": false_alarms}


def summary_line(result: dict | None = None) -> str:
    r = result if result is not None else load()
    if not r:
        return "Accuracy benchmark: not measured for this version."
    return (f"Accuracy benchmark (TForge code-pattern rules, measured for v{r['version']}): {r['caught']} of "
            f"{r['rules']} planted flaws caught, {r['false_alarms']} false alarm(s) on {r['safe_twins_checked']} "
            "safe look-alikes. Scanners from other projects (Bandit, Trivy, gitleaks) are measured by their makers.")


def load() -> dict | None:
    try:
        return json.loads(RESULT_FILE.read_text())
    except (OSError, ValueError):
        return None


if __name__ == "__main__":
    res = measure()
    print(summary_line(res))
    if "--write" in sys.argv:
        RESULT_FILE.write_text(json.dumps(res, indent=1) + "\n")
    sys.exit(0 if not res["missed"] and not res["false_alarms"] else 1)
