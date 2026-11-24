"""`code-reviewer scan <folder or git URL>`: run every check, write the report, exit 1 if the gate fails."""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import MIN_PYTHON, __version__, baseline, report
from .models import Review, Severity
from .scanners import default_scanners

import os

DEFAULT_POLICIES = Path(os.environ.get("CODE_REVIEWER_POLICIES", Path(__file__).resolve().parents[2] / "policies"))


def _commit(root: Path) -> str:
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "not a git checkout"


def _clone(url: str, ref: str | None, into: Path) -> Path:
    dest = into / "src"
    cmd = ["git", "clone", "--quiet", url, str(dest)]  # full history: the secrets scan reads it
    subprocess.run(cmd, check=True)
    if ref:
        subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", ref], check=True)
    return dest


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < MIN_PYTHON:
        print(f"code-reviewer needs Python {'.'.join(map(str, MIN_PYTHON))} or newer "
              f"(this is {sys.version.split()[0]}).", file=sys.stderr)
        return 2

    p = argparse.ArgumentParser(prog="code-reviewer", description=__doc__)
    p.add_argument("--version", action="version", version=f"code-reviewer {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="review a project folder or git URL")
    s.add_argument("target", help="path to a project folder, or a git URL to clone")
    s.add_argument("--ref", help="branch, tag or commit to check out after cloning")
    s.add_argument("--out", default="review-output", help="folder for the reports (default: review-output)")
    s.add_argument("--fail-at", default="HIGH", choices=[x.name for x in Severity],
                   help="lowest severity that fails the review (default: HIGH)")
    s.add_argument("--policies", default=str(DEFAULT_POLICIES), help="folder holding policies and regulations")
    s.add_argument("--ai", action="store_true",
                   help="add the Claude review (sends redacted code to the AI; see --ai-dry-run)")
    s.add_argument("--ai-dry-run", action="store_true",
                   help="write exactly what --ai would send to ai-payload.txt, without sending anything")
    s.add_argument("--semgrep-config", action="append", default=[],
                   help="extra Semgrep config, e.g. p/default (needs semgrep.dev access)")
    a = p.parse_args(argv)

    fail_at = Severity[a.fail_at]
    with tempfile.TemporaryDirectory(prefix="code-reviewer-") as tmp:
        if "://" in a.target or a.target.startswith("git@"):
            root, label = _clone(a.target, a.ref, Path(tmp)), a.target
        else:
            root, label = Path(a.target).resolve(), Path(a.target).resolve().name
            if not root.is_dir():
                print(f"not a folder: {root}", file=sys.stderr)
                return 2
        review, notes = execute(root, label, a.semgrep_config)
        if a.ai or a.ai_dry_run:
            from .ai.review import AIReviewer
            reviewer = AIReviewer()
            Path(a.out).mkdir(parents=True, exist_ok=True)
            if a.ai_dry_run:
                (Path(a.out) / "ai-payload.txt").write_text(reviewer.payload(root, review.findings))
                print(f"  AI dry run: payload written to {Path(a.out).resolve()}/ai-payload.txt (nothing sent)")
            else:
                review.results.append(reviewer.review(root, review.findings))

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    md = report.markdown(review, fail_at, Path(a.policies), notes)
    (out / "report.md").write_text(md)
    (out / "report.html").write_text(report.to_html(md, f"Code review: {label}"))
    (out / "report.json").write_text(report.to_json(review, fail_at))
    (out / "report.sarif").write_text(report.to_sarif(review))

    passed, reasons = report.gate(review, fail_at)
    counts = {s.name: sum(f.severity == s for f in review.findings) for s in Severity}
    print(f"code-reviewer: {'PASS' if passed else 'FAIL'}  "
          + "  ".join(f"{k} {counts[k]}" for k in ("BLOCKER", "HIGH", "MED", "LOW")))
    for r in reasons:
        print(f"  - {r}")
    print(f"  reports: {out.resolve()}/report.html (also .md, .json, .sarif)")
    return 0 if passed else 1


def execute(root: Path, label: str, extra_semgrep: list[str]) -> tuple[Review, list[str]]:
    scanners = default_scanners(extra_semgrep)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda sc: sc.execute(root), scanners))
    # Bandit and our Semgrep rules often flag the same line; keep the TForge rule (it has the why/fix text).
    tf_lines = [(f.file, f.line or 0) for r in results if r.name == "semgrep" for f in r.findings]
    for r in results:
        if r.name == "bandit":
            r.findings = [f for f in r.findings if f.rule_id != "BANDIT-B110"  # covered by TF-SILENT-EXCEPT
                          and not any(f.file == fl and abs((f.line or 0) - ln) <= 3 for fl, ln in tf_lines)]
    excluded = baseline.load_excludes(root)
    if excluded:
        for r in results:
            r.findings = [f for f in r.findings if not any(f.file == e or f.file.startswith(e.rstrip("/") + "/")
                                                           for e in excluded)]
    accepted, notes = baseline.load(root)
    notes += [f"path excluded from findings: {e}" for e in excluded]
    kept = []
    for r in results:
        r.findings, ok = baseline.split(r.findings, accepted)
        kept += ok
    review = Review(target=label, commit=_commit(root),
                    started=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                    results=results, accepted=kept)
    return review, notes


if __name__ == "__main__":
    sys.exit(main())
