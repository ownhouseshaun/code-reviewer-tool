"""The review engine. The command, the web app and the installed app all call `run_review()`, so all three
always give the same result."""

from __future__ import annotations

import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import os
import re

from . import __version__, baseline, policy, profile, report, summary, timefmt
from .models import Finding, Review, ScannerResult, Severity, Status
from .scanners import default_scanners
from .scanners.base import OUTPUT_MARKER

import sys


def _policies_dir() -> Path:
    if os.environ.get("CODE_REVIEWER_POLICIES"):
        return Path(os.environ["CODE_REVIEWER_POLICIES"])
    if getattr(sys, "frozen", False):  # inside the installed app
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "policies"
    return Path(__file__).resolve().parents[2] / "policies"


DEFAULT_POLICIES = _policies_dir()


@dataclass
class Outcome:
    passed: bool
    reasons: list[str]
    counts: dict[str, int]
    out: Path
    label: str
    profile_name: str
    stage: str
    ai_status: str = "off"
    draft: Path | None = None
    files: dict[str, Path] = field(default_factory=dict)
    verdict: dict = field(default_factory=dict)          # key, title, colour, line (report.verdict)
    groups: list = field(default_factory=list)           # [(count, kind)] of release-stopping findings


def _commit(root: Path) -> str:
    from .scanners.base import git_history_here, safe_git_env
    if git_history_here(root):
        return "not available (not a git checkout, e.g. uploaded as a zip)"
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], env=safe_git_env(root),
                              capture_output=True, text=True, check=True, timeout=60).stdout.strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return "not available (not a git checkout, e.g. uploaded as a zip)"


def clone(url: str, ref: str | None, into: Path) -> Path:
    dest = into / "src"
    subprocess.run(["git", "clone", "--quiet", url, str(dest)], check=True)  # full history: secrets scan reads it
    if ref:
        subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", ref], check=True)
    return dest


def run_review(root: Path, label: str, out: Path, prof: "profile.Profile | None" = None, *,
               fail_at: Severity | None = None, ai: bool = True, ai_dry_run: bool = False,
               extra_semgrep: list[str] | None = None, policies: Path = DEFAULT_POLICIES,
               progress: Callable[[str], None] = lambda _m: None, ai_settings: dict | None = None,
               extra_notes: list[str] | None = None, heartbeat: int = 0, source: str = "") -> Outcome:
    """Run every check on the code in `root` and write both outputs to `out`."""
    prof = prof if prof is not None else profile.load(root)
    fail_at = fail_at or policy.gate_for(prof)
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / OUTPUT_MARKER).write_text("Reports written by code-reviewer. This folder is never scanned.\n")

    progress(f"Reviewing {label} ({'profile: ' + prof.stage + ' project' if prof.present else 'no profile: default checks'})")
    runs = consistency_runs()
    if runs == 1:
        review, notes = execute(root, label, extra_semgrep or [], prof, progress, heartbeat)
        review.results.append(ScannerResult(
            "consistency-check", "Every review runs twice on the same code; the two results must be identical",
            Status.NOT_RUN, "switched off (allowed in the test suite only): this review ran once"))
    else:
        # Every review runs twice, independently, and the two results are compared (no single run is trusted).
        progress("Run 1 of 2")
        review, notes = execute(root, label, extra_semgrep or [], prof, progress, heartbeat)
        progress("Run 2 of 2 (consistency check: the same code must give the same result)")
        second, _ = execute(root, label, extra_semgrep or [], prof, progress, heartbeat)
        review.results.append(compare_runs(review, second))
        progress("Consistency check: " + review.results[-1].detail)
    notes += extra_notes or []
    review.source = source or label

    ai_status = "off"
    # Stage 1 (docs/roadmap.md): nothing is sent to an AI model until Stage 2's IP masking is built and proven.
    # A dry run (writes what WOULD be sent, sends nothing) stays available for testing the masking.
    if prof.ai_review_allowed and ai and not ai_dry_run and os.environ.get("CODE_REVIEWER_STAGE2_AI") != "enabled":
        ai_status = "off: locked until Stage 2 (masking of TForge code must be built and proven first)"
        progress("AI review not run: locked until Stage 2 (nothing is sent to an AI model in Stage 1)")
    elif ai_dry_run or (prof.ai_review_allowed and ai):
        from .ai.review import AIReviewer
        context = "; ".join(x for x in (prof.description, prof.notes) if x) if prof.present else ""
        reviewer = AIReviewer(**(ai_settings or {}), context=context)
        if ai_dry_run:
            (out / "ai-payload.txt").write_text(reviewer.payload(root, review.findings))
            ai_status = "dry run: payload written, nothing sent"
            progress("AI dry run: what would be sent is in ai-payload.txt (nothing was sent)")
        else:
            progress("Running the AI review (redacted code is sent to Claude)")
            result = reviewer.review(root, review.findings)
            review.results.append(result)
            ai_status = f"{result.status}: {result.detail}"

    progress("Writing the reports")
    passed, reasons = report.gate(review, fail_at)
    plain = summary.write(review, passed, reasons, prof, fail_at)
    tech = report.markdown(review, fail_at, Path(policies), notes)
    name = prof.name or label
    files = {
        "summary_html": out / "review-summary.html", "summary_md": out / "review-summary.md",
        "technical_html": out / "review-technical.html", "technical_md": out / "review-technical.md",
        "json": out / "review.json", "sarif": out / "review.sarif",
    }
    files["summary_md"].write_text(plain)
    files["summary_html"].write_text(report.to_html(plain, f"Review summary: {name}"))
    files["technical_md"].write_text(tech)
    files["technical_html"].write_text(report.to_html(tech, f"Technical review: {name}"))
    files["json"].write_text(report.to_json(review, fail_at))
    files["sarif"].write_text(report.to_sarif(review))
    draft_text = baseline.draft_known_issues(review, fail_at) if prof.stage == "existing" and not passed else None
    draft = None
    if draft_text:
        draft = out / "known-issues-draft.json"
        draft.write_text(draft_text)
    counts = {s.name: sum(f.severity == s for f in review.findings if f.tool != "ai-review") for s in Severity}
    v = report.verdict(passed, reasons, counts, fail_at)
    progress(f"{v['title']}: " + ", ".join(f"{k} {counts[k]}" for k in ("BLOCKER", "HIGH", "MED", "LOW")))
    return Outcome(passed, reasons, counts, out, label, name, prof.stage if prof.present else "no profile",
                   ai_status, draft, files, v, report.groups(review.findings, fail_at))


def execute(root: Path, label: str, extra_semgrep: list[str], prof=None,
            progress: Callable[[str], None] = lambda _m: None, heartbeat: int = 0) -> tuple[Review, list[str]]:
    """Run every scanner. With `heartbeat` (seconds), say which checks are still running at that interval, so a
    long review never looks frozen."""
    prof = prof if prof is not None else profile.load(root)
    scanners = default_scanners(extra_semgrep, prof)
    running: dict[str, float] = {}
    lock, done = threading.Lock(), threading.Event()

    def one(sc):
        with lock:
            running[sc.name] = time.monotonic()
        try:
            result = sc.execute(root)
        finally:
            with lock:
                running.pop(sc.name, None)
        why = f" ({result.detail})" if result.status != Status.RAN and result.detail else ""
        progress(f"  {sc.name}: {result.status}{why}")
        return result

    def beat():
        while not done.wait(heartbeat):
            with lock:
                now = time.monotonic()
                busy = [f"{n} ({int(now - t) // 60}m)" for n, t in running.items()]
            if busy:
                progress("  still running: " + ", ".join(busy))
    progress(f"Running {len(scanners)} checks")
    if heartbeat:
        threading.Thread(target=beat, daemon=True).start()
    pool = ThreadPoolExecutor(max_workers=4)
    try:
        results = list(pool.map(one, scanners))
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)   # stop at once; the caller says "Review stopped."
        raise
    finally:
        done.set()
    pool.shutdown()
    # Trivy and the built-in check both report root containers; keep Trivy's (it names the exact rule).
    trivy_root = {f.file for r in results if r.name == "trivy" for f in r.findings if f.rule_id == "TRIVY-DS-0002"}
    for r in results:
        if r.name == "project-hygiene":
            r.findings = [f for f in r.findings if not (f.rule_id == "HYG-DOCKER-ROOT" and f.file in trivy_root)]
    _merge_overlaps(results)
    # Test code does not ship. Risky patterns there (eval in a test, Math.random for a test ID, asserts) are noted
    # at LOW so they never fail a review on their own. Secrets are the exception: a real key in a test still leaks.
    from .scanners.dataflows import _is_test
    relaxed_tests = not (prof.present and prof.test_code == "strict")
    for r in results:
        if r.name not in ("semgrep", "bandit") or not relaxed_tests:
            continue
        kept_findings = []
        for f in r.findings:
            if _is_test(f.file):
                if f.rule_id == "BANDIT-B101":
                    continue  # asserts are how Python tests work
                if f.category != "secrets" and f.severity > Severity.LOW:
                    f.severity = Severity.LOW
                    f.title = f"{f.title} (test code)"
            kept_findings.append(f)
        r.findings = kept_findings
    # Some tools walk folders themselves; drop anything they found in code-reviewer's own report folders.
    report_dirs = [str(m.parent.relative_to(root)) for m in root.rglob(OUTPUT_MARKER)]
    if report_dirs:
        for r in results:
            r.findings = [f for f in r.findings if not any(f.file.startswith(d + "/") for d in report_dirs)]
    _scrub([f for r in results for f in r.findings])  # before baseline matching, so fingerprints are stable
    excluded = baseline.load_excludes(root) + (prof.skip_paths if prof.present else [])
    if excluded:
        for r in results:
            r.findings = [f for f in r.findings if not any(f.file == e or f.file.startswith(e.rstrip("/") + "/")
                                                           for e in excluded)]
            if r.name == "routes":
                from .scanners.routes import summarise
                r.routes = [x for x in r.routes if not any(x["file"] == e or x["file"].startswith(e.rstrip("/") + "/")
                                                           for e in excluded)]
                r.detail = summarise(r.routes)
    results.append(_profile_result(prof))
    effects = policy.apply(results, prof)
    results[-1].detail += ("; " if results[-1].detail else "") + f"{len(effects)} profile setting(s) applied" if effects else ""
    accepted, notes = baseline.load(root)
    notes += [f"path excluded from findings: {e}" for e in excluded]
    kept = []
    for r in results:
        r.findings, ok = baseline.split(r.findings, accepted)
        kept += ok
    _add_context(root, [f for r in results for f in r.findings] + [f for f, _ in kept])
    review = Review(target=label, commit=_commit(root),
                    started=timefmt.stamp(),
                    results=results, accepted=kept, profile_effects=effects,
                    coverage=_coverage(root, results, excluded))
    return review, notes


# A Bandit check and the TForge rules that report the same flaw. A Bandit finding is dropped only when one of
# these fires within 3 lines; a different flaw on a nearby line (e.g. a predictable /tmp file next to a shell
# command) is a separate finding and must stay.
BANDIT_SAME_AS = {
    "B102": {"TF-AI-OUTPUT-EXECUTED"},
    "B301": {"TF-PICKLE-FROM-REQUEST"}, "B302": {"TF-PICKLE-FROM-REQUEST"},
    "B506": {"TF-YAML-UNSAFE-FROM-REQUEST"},
    "B602": {"TF-SHELL-FROM-REQUEST", "TF-AI-OUTPUT-EXECUTED"},
    "B604": {"TF-SHELL-FROM-REQUEST", "TF-AI-OUTPUT-EXECUTED"},
    "B605": {"TF-SHELL-FROM-REQUEST", "TF-AI-OUTPUT-EXECUTED"},
    "B608": {"TF-SQL-STRING-BUILD", "TF-SQL-DYNAMIC-NAMES"},
    "B501": {"TF-REQUESTS-VERIFY-FALSE"}, "B201": {"TF-DEBUG-ENABLED"},
    "B311": {"TF-INSECURE-RANDOM-TOKEN"}, "B308": {"TF-MARK-SAFE"}, "B703": {"TF-MARK-SAFE"},
    "B320": {"TF-XXE"}, "B410": {"TF-XXE"},
    "B307": {"TF-AI-OUTPUT-EXECUTED", "AGENT-TOOL-RUNS-MODEL-INPUT"},
}
_DEP_NAME = (re.compile(r"^DEP-VULN-(.+)$"), re.compile(r"^DEP-(.+)@"), re.compile(r"^NPM-(.+)$"))


def _dep_key(f: Finding) -> tuple | None:
    if f.category != "dependencies":
        return None
    for pat in _DEP_NAME:
        m = pat.match(f.rule_id)
        if m:
            return f.file, m.group(1).lower().replace("_", "-")
    return None


def _merge_overlaps(results: list[ScannerResult]) -> None:
    """One flaw, one finding. Where two tools report the same flaw, keep one finding at the stricter severity and
    say which tools agreed; never drop a finding about a different flaw."""
    tf = [(f.rule_id, f.file, f.line or 0) for r in results if r.name in ("semgrep", "agent-tools") for f in r.findings]
    for r in results:
        if r.name == "bandit":
            r.findings = [f for f in r.findings if f.rule_id != "BANDIT-B110"  # covered by TF-SILENT-EXCEPT
                          and not any(rule in BANDIT_SAME_AS.get(f.rule_id.removeprefix("BANDIT-"), ())
                                      and f.file == fl and abs((f.line or 0) - ln) <= 3 for rule, fl, ln in tf)]
    # A key exposed through NEXT_PUBLIC_ and also found by the secret scanners is one flaw: keep the secret finding
    # (it is critical either way) and say it is also published to every browser.
    exposed = {(f.file, f.line) for r in results if r.name == "semgrep" for f in r.findings
               if f.rule_id == "TF-NEXT-PUBLIC-SECRET"}
    secret_lines = set()
    for r in results:
        if r.name == "secrets":
            for f in r.findings:
                if (f.file, f.line) in exposed:
                    secret_lines.add((f.file, f.line))
                    f.title += " (also published to every browser through NEXT_PUBLIC_)"
    for r in results:
        if r.name == "semgrep":
            r.findings = [f for f in r.findings
                          if not (f.rule_id == "TF-NEXT-PUBLIC-SECRET" and (f.file, f.line) in secret_lines)]
    # The profile's sensitive-route rule and the general route rule report the same unprotected route.
    project_routes = {(fl, ln) for rule, fl, ln in tf if rule == "TF-PROJECT-ROUTE-NO-AUTH"}
    for r in results:
        if r.name == "semgrep":
            r.findings = [f for f in r.findings
                          if not (f.rule_id == "TF-JS-ROUTE-NO-AUTH" and (f.file, f.line or 0) in project_routes)]
    # pip-audit, npm audit and Trivy report the same vulnerable library. Trivy's text names the CVEs and the
    # version that fixes them all, so its finding is kept, raised to the stricter severity if another tool says so.
    order = {"trivy": 0, "pip-audit": 1, "npm-audit": 2}
    groups: dict[tuple, list[tuple[ScannerResult, Finding]]] = {}
    for r in results:
        if r.name in order:
            for f in r.findings:
                key = _dep_key(f)
                if key:
                    groups.setdefault(key, []).append((r, f))
    merged: dict[str, int] = {}
    for items in groups.values():
        if len({r.name for r, _ in items}) < 2:
            continue
        items.sort(key=lambda rf: order[rf[0].name])
        keep_r, keep = items[0]
        keep.severity = max(f.severity for _, f in items)
        others = sorted({r.name for r, _ in items} - {keep_r.name})
        keep.tool = "+".join([keep_r.name, *others])
        keep.title += f" (also reported by {', '.join(others)})"
        for r, f in items[1:]:
            r.findings.remove(f)
            merged[r.name] = merged.get(r.name, 0) + 1
    for r in results:
        if merged.get(r.name):
            note = f"{merged[r.name]} finding(s) merged with another tool's report of the same library"
            r.detail = f"{r.detail}; {note}" if r.detail else note


def consistency_runs() -> int:
    """2 in normal use. Only the test suite may set CODE_REVIEWER_CONSISTENCY_RUNS=1 (for speed); every report
    then says plainly that the consistency check was switched off."""
    return 1 if os.environ.get("CODE_REVIEWER_CONSISTENCY_RUNS") == "1" else 2


def _key(f: Finding) -> tuple:
    return (f.rule_id, f.file, f.line, f.severity.name, f.evidence.strip()[:200])


def compare_runs(first: Review, second: Review) -> ScannerResult:
    """Compare two independent runs on the same code. Any difference makes the review Incomplete, and nothing is
    dropped: a finding seen in only one run is added to the review and marked as such."""
    a = {_key(f): f for f in first.findings}
    b = {_key(f): f for f in second.findings}
    only_first, only_second = [a[k] for k in a.keys() - b.keys()], [b[k] for k in b.keys() - a.keys()]
    status_a = {r.name: r.status for r in first.results}
    status_b = {r.name: r.status for r in second.results}
    status_diff = sorted(n for n in status_a.keys() | status_b.keys() if status_a.get(n) != status_b.get(n))
    for f in only_first:
        f.title += " (found in only one of the two runs)"
    by_name = {r.name: r for r in first.results}
    for f in only_second:
        f.title += " (found in only one of the two runs)"
        target = by_name.get(f.tool) or next((r for r in first.results if any(x.tool == f.tool for x in r.findings)),
                                              first.results[-1])
        target.findings.append(f)
    covers = "Every review runs twice on the same code; the two results must be identical"
    if not (only_first or only_second or status_diff):
        return ScannerResult("consistency-check", covers, Status.RAN,
                             f"both runs identical ({len(a)} finding(s), {len(status_a)} checks)")
    parts = []
    if only_first or only_second:
        parts.append(f"{len(only_first) + len(only_second)} finding(s) appeared in only one run "
                     f"({len(only_first)} only in run 1, {len(only_second)} only in run 2)")
    if status_diff:
        parts.append("checks that ran differently: " + ", ".join(status_diff))
    return ScannerResult("consistency-check", covers, Status.FAILED,
                         "the two runs differ: " + "; ".join(parts) + ". All findings from both runs are kept.")


# Which checks read which kind of file. "secrets", "data-flows" and "project-hygiene" read every file.
LANGUAGES = {".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
             ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".cs": "C#",
             ".rb": "Ruby", ".php": "PHP", ".rs": "Rust", ".swift": "Swift", ".c": "C", ".cpp": "C++", ".sh": "Shell",
             ".sql": "SQL", ".html": "HTML", ".vue": "Vue", ".svelte": "Svelte"}


def _coverage(root: Path, results: list[ScannerResult], excluded: list[str]) -> dict:
    """What was analysed, by what, and what was left out, so 'RAN' never implies coverage that isn't there."""
    from .scanners.base import EXCLUDED_DIRS, iter_files
    from .scanners.static import rule_languages
    ran = {r.name for r in results if r.status == Status.RAN}
    rule_langs = {l.lower() for l in rule_languages()}
    counts: dict[str, int] = {}
    for p in iter_files(root):
        lang = LANGUAGES.get(p.suffix.lower())
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    rows = []
    for lang, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        by = ["secrets", "data-flows"]
        if "semgrep" in ran and lang.lower() in rule_langs:
            by.append("code-pattern rules (semgrep)")
        if lang == "Python" and "bandit" in ran:
            by.append("Python security (bandit)")
        gap = "" if any("semgrep" in b for b in by) or lang in ("HTML", "SQL", "Shell") else \
            f"no code-pattern rules for {lang} yet: only secrets and outside services were checked"
        rows.append({"language": lang, "files": n, "checked_by": by, "gap": gap})
    present: set[str] = set()
    for _dirpath, dirnames, _files in os.walk(root):   # one walk; never descends into the skipped folders
        present |= {d for d in dirnames if d in EXCLUDED_DIRS and d != "review-output"}
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
    present = sorted(present)
    left_out = [f"{d}/ (dependencies, tool caches or build output, never reviewed)" for d in present]
    left_out += [f"{e} (left out by the project's settings)" for e in excluded]
    limits = [c for r in results for c in r.coverage]
    return {"languages": rows, "left_out": left_out, "limits": limits}


def _scrub(findings: list[Finding]) -> None:
    """Tools sometimes quote the secret they found (Bandit puts it in the title). Reports must not repeat it."""
    from .ai.redact import redact
    for f in findings:
        f.title, f.evidence, f.why = redact(f.title)[0].rstrip(". "), redact(f.evidence)[0], redact(f.why)[0]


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
