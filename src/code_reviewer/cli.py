"""`code-reviewer` (in a project folder) or `code-reviewer <folder or git URL>`: one command runs everything.

It reads the project profile, runs every check and the AI review the profile allows, and writes two
outputs: a plain-English summary and a technical report. Exit code 0 = pass, 1 = fail, 2 = could not run.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import MIN_PYTHON, __version__, baseline, profile, report, summary
from .models import Finding, Review, ScannerResult, Severity, Status
from .scanners import default_scanners
from .scanners.base import OUTPUT_MARKER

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
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "scan":  # older form, still accepted
        argv = argv[1:]

    p = argparse.ArgumentParser(
        prog="code-reviewer",
        description="Review a project's code. Run it in the project folder: one command does everything.")
    p.add_argument("--version", action="version", version=f"code-reviewer {__version__}")
    p.add_argument("target", nargs="?", default=".", help="project folder or git URL (default: this folder)")
    p.add_argument("--ref", help="branch, tag or commit to check out after cloning")
    p.add_argument("--out", default="review-output", help="folder for the reports (default: review-output)")
    p.add_argument("--fail-at", choices=[x.name for x in Severity],
                   help="override the strictness the project stage sets (new: MED, existing: HIGH)")
    p.add_argument("--no-ai", action="store_true", help="skip the AI review even if the profile allows it")
    p.add_argument("--ai-dry-run", action="store_true",
                   help="write exactly what the AI review would send to ai-payload.txt, and send nothing")
    p.add_argument("--policies", default=str(DEFAULT_POLICIES), help=argparse.SUPPRESS)
    p.add_argument("--semgrep-config", action="append", default=[],
                   help="extra Semgrep config, e.g. p/default (needs semgrep.dev access)")
    a = p.parse_args(argv)
    out = Path(a.out).resolve()

    with tempfile.TemporaryDirectory(prefix="code-reviewer-") as tmp:
        is_url = "://" in a.target or a.target.startswith("git@")
        if is_url:
            root, label = _clone(a.target, a.ref, Path(tmp)), a.target
        else:
            root, label = Path(a.target).resolve(), Path(a.target).resolve().name
            if not root.is_dir():
                print(f"not a folder: {root}", file=sys.stderr)
                return 2

        prof = profile.load(root)
        if not prof.present and not is_url and profile.can_ask():
            profile.interactive_init(root)
            prof = profile.load(root)
        fail_at = Severity[a.fail_at] if a.fail_at else (Severity.MED if prof.stage == "new" else Severity.HIGH)

        print(f"code-reviewer {__version__}: reviewing {label} "
              f"({'profile: ' + prof.stage + ' project' if prof.present else 'no profile: default checks'})")
        review, notes = execute(root, label, a.semgrep_config, prof)

        if a.ai_dry_run or (prof.ai_review_allowed and not a.no_ai):
            from .ai.review import AIReviewer
            reviewer = AIReviewer()
            if a.ai_dry_run:
                out.mkdir(parents=True, exist_ok=True)
                (out / OUTPUT_MARKER).write_text("Reports written by code-reviewer. This folder is never scanned.\n")
                (out / "ai-payload.txt").write_text(reviewer.payload(root, review.findings))
                print(f"  AI dry run: what would be sent is in {out}/ai-payload.txt (nothing was sent)")
            else:
                print("  running the AI review (redacted code is sent to Claude)...")
                review.results.append(reviewer.review(root, review.findings))

    passed, reasons = report.gate(review, fail_at)
    out.mkdir(parents=True, exist_ok=True)
    (out / OUTPUT_MARKER).write_text("Reports written by code-reviewer. This folder is never scanned.\n")
    plain = summary.write(review, passed, reasons, prof, fail_at)
    tech = report.markdown(review, fail_at, Path(a.policies), notes)
    (out / "review-summary.md").write_text(plain)
    (out / "review-summary.html").write_text(report.to_html(plain, f"Review summary: {prof.name or label}"))
    (out / "review-technical.md").write_text(tech)
    (out / "review-technical.html").write_text(report.to_html(tech, f"Technical review: {prof.name or label}"))
    (out / "review.json").write_text(report.to_json(review, fail_at))
    (out / "review.sarif").write_text(report.to_sarif(review))
    draft = baseline.draft_known_issues(review, fail_at) if prof.stage == "existing" and not passed else None
    if draft:
        (out / "known-issues-draft.json").write_text(draft)

    counts = {s.name: sum(f.severity == s for f in review.findings if f.tool != "ai-review") for s in Severity}
    print(f"code-reviewer: {'PASS' if passed else 'FAIL'}  "
          + "  ".join(f"{k} {counts[k]}" for k in ("BLOCKER", "HIGH", "MED", "LOW")))
    for r in reasons:
        print(f"  - {r}")
    print(f"  summary:   {out}/review-summary.html")
    print(f"  technical: {out}/review-technical.html  (also .md, review.json, review.sarif)")
    if draft:
        print(f"  known issues: {out}/known-issues-draft.json lists the open problems. Give each an owner and due "
              f"date and save it as {baseline.BASELINE_FILE} in the project to track them (BLOCKERs can't be parked).")
    return 0 if passed else 1


def execute(root: Path, label: str, extra_semgrep: list[str], prof=None) -> tuple[Review, list[str]]:
    prof = prof if prof is not None else profile.load(root)
    scanners = default_scanners(extra_semgrep, prof)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda sc: sc.execute(root), scanners))
    # Bandit and our Semgrep rules often flag the same line; keep the TForge rule (it has the why/fix text).
    tf_lines = [(f.file, f.line or 0) for r in results if r.name == "semgrep" for f in r.findings]
    for r in results:
        if r.name == "bandit":
            r.findings = [f for f in r.findings if f.rule_id != "BANDIT-B110"  # covered by TF-SILENT-EXCEPT
                          and not any(f.file == fl and abs((f.line or 0) - ln) <= 3 for fl, ln in tf_lines)]
    # Some tools walk folders themselves; drop anything they found in code-reviewer's own report folders.
    report_dirs = [str(m.parent.relative_to(root)) for m in root.rglob(OUTPUT_MARKER)]
    if report_dirs:
        for r in results:
            r.findings = [f for f in r.findings if not any(f.file.startswith(d + "/") for d in report_dirs)]
    _scrub([f for r in results for f in r.findings])  # before baseline matching, so fingerprints are stable
    excluded = baseline.load_excludes(root)
    if excluded:
        for r in results:
            r.findings = [f for f in r.findings if not any(f.file == e or f.file.startswith(e.rstrip("/") + "/")
                                                           for e in excluded)]
    results.append(_profile_result(prof))
    accepted, notes = baseline.load(root)
    notes += [f"path excluded from findings: {e}" for e in excluded]
    kept = []
    for r in results:
        r.findings, ok = baseline.split(r.findings, accepted)
        kept += ok
    _add_context(root, [f for r in results for f in r.findings] + [f for f, _ in kept])
    review = Review(target=label, commit=_commit(root),
                    started=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                    results=results, accepted=kept)
    return review, notes


def _scrub(findings: list[Finding]) -> None:
    """Tools sometimes quote the secret they found (Bandit puts it in the title). Reports must not repeat it."""
    from .ai.redact import redact
    for f in findings:
        f.title, f.evidence, f.why = redact(f.title)[0], redact(f.evidence)[0], redact(f.why)[0]


def _add_context(root: Path, findings: list[Finding], around: int = 3) -> None:
    """Numbered source lines around each finding for the technical report, with secrets redacted, so the
    report can be shared without spreading what it found."""
    from .ai.redact import redact
    cache: dict[str, list[str]] = {}
    for f in findings:
        if not f.line or f.category == "secrets":
            continue
        if f.file not in cache:
            try:
                cache[f.file] = (root / f.file).read_text(errors="replace").splitlines()
            except OSError:
                cache[f.file] = []
        lines = cache[f.file]
        lo, hi = max(1, f.line - around), min(len(lines), f.line + around)
        block = "\n".join(f"{'>' if n == f.line else ' '}{n:5d} | {lines[n - 1]}" for n in range(lo, hi + 1))
        f.context = redact(block)[0]


def _profile_result(prof) -> ScannerResult:
    findings = []
    if not prof.present:
        findings.append(Finding(
            "PROFILE-MISSING", Severity.MED, "The project has no profile (.code-reviewer.yml)", ".code-reviewer.yml",
            None, "built-in", why="Without a profile the review cannot check approved services, approved AI models, "
            "sensitive routes or the regulations specific to this project, and the AI review stays off.",
            fix="Run code-reviewer in the project folder in a terminal; it asks a few questions and writes the profile.",
            category="configuration"))
    elif not prof.owner:
        findings.append(Finding(
            "PROFILE-NO-OWNER", Severity.MED, "The project profile names no owner", ".code-reviewer.yml", None,
            "built-in", why="Nobody can sign off exceptions or known issues.",
            fix="Add project.owner to .code-reviewer.yml.", category="configuration"))
    detail = (f"{prof.stage} project, {prof.exposure}" if prof.present else "no profile") + \
             (f"; {'; '.join(prof.problems)}" if prof.problems and prof.present else "")
    return ScannerResult("project-profile", "Project profile: stage, exposure, data, approved services and models",
                         Status.RAN, detail, findings)


if __name__ == "__main__":
    sys.exit(main())
