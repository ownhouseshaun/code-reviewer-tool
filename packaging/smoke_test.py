"""Run the packaged command on the planted-flaw fixture and check it behaves exactly like the source version.

    python packaging/smoke_test.py path/to/dist/CodeReviewer
Fails unless every required scanner ran inside the package and the planted flaws were found.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
dist = Path(sys.argv[1])
exe = dist / ("code-reviewer.exe" if os.name == "nt" else "code-reviewer")
if not exe.exists():  # macOS .app bundle layout
    exe = next(dist.rglob("code-reviewer"), exe)
out = Path(tempfile.mkdtemp())
env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")}
p = subprocess.run([str(exe), str(ROOT / "tests" / "fixtures" / "vulnerable_app"), "--out", str(out), "--no-ai"],
                   capture_output=True, text=True, env=env, timeout=1200)
print(p.stdout[-3000:], p.stderr[-3000:])
data = json.loads((out / "review.json").read_text())
status = {s["name"]: s["status"] for s in data["scanners"]}
print("scanner status:", status)
required = ["secrets", "semgrep", "bandit", "pip-audit", "project-hygiene", "data-flows", "strengths"]
problems = [f"{n} did not run inside the package ({status.get(n)})" for n in required if status.get(n) != "RAN"]
if "trivy" in status and status["trivy"] != "RAN":
    problems.append(f"bundled trivy did not run ({status['trivy']})")
rules = {f["rule_id"] for f in data["findings"]}
for must in ("TF-SQL-STRING-BUILD", "TF-JS-ROUTE-NO-AUTH", "TF-AI-PROMPT-INJECTION", "HYG-ENV-COMMITTED"):
    if must not in rules:
        problems.append(f"planted flaw not found: {must}")
if p.returncode != 1:
    problems.append(f"exit code {p.returncode}, expected 1 (FAIL) for the planted-flaw fixture")
for name in ("review-summary.html", "review-technical.html", "review.sarif"):
    if not (out / name).exists():
        problems.append(f"missing output {name}")
print("\n".join(problems) or "Smoke test passed: the packaged app behaves like the source version.")
sys.exit(1 if problems else 0)
