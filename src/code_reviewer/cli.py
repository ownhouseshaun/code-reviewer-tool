"""`code-reviewer` (in a project folder) or `code-reviewer <folder, zip or git URL>`: one command runs everything.

It reads the project profile, runs every check and the AI review the profile allows, and writes two
outputs: a plain-English summary and a technical report. Exit code 0 = pass, 1 = fail, 2 = could not run.
The web app and the installed app use the same engine (engine.run_review).
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

from . import MIN_PYTHON, __version__, baseline, profile
from .engine import DEFAULT_POLICIES, clone, execute, run_review  # noqa: F401  (execute re-exported for tests)
from .models import Severity


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < MIN_PYTHON:
        print(f"code-reviewer needs Python {'.'.join(map(str, MIN_PYTHON))} or newer "
              f"(this is {sys.version.split()[0]}).", file=sys.stderr)
        return 2
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--tool"] and len(argv) >= 2:  # packaged apps run their bundled scanners this way
        from .tooldispatch import run_tool
        return run_tool(argv[1], argv[2:])
    if argv and argv[0] == "scan":  # older form, still accepted
        argv = argv[1:]

    p = argparse.ArgumentParser(
        prog="code-reviewer",
        description="Review a project's code. Run it in the project folder: one command does everything.")
    p.add_argument("--version", action="version", version=f"code-reviewer {__version__}")
    p.add_argument("target", nargs="?", default=".", help="project folder, .zip file or git URL (default: this folder)")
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

    start = time.monotonic()

    def say(msg: str) -> None:
        """Progress as it happens (the same log the web app shows), with the time since the start."""
        m, sec = divmod(int(time.monotonic() - start), 60)
        print(f"[{m:3d}m {sec:02d}s] {msg}", flush=True)

    with tempfile.TemporaryDirectory(prefix="code-reviewer-") as tmp:
        is_url = "://" in a.target or a.target.startswith("git@")
        notes: list[str] = []
        print(f"code-reviewer {__version__}", flush=True)
        if is_url:
            say("Fetching the repository")
            root, label = clone(a.target, a.ref, Path(tmp)), a.target
        elif a.target.lower().endswith(".zip"):
            from .app.intake import IntakeError, extract_zip
            zpath = Path(a.target).resolve()
            if not zpath.is_file():
                print(f"no such zip file: {zpath}", file=sys.stderr)
                return 2
            # Unpacked inside the temporary folder: fast even when the zip sits on a slow shared drive.
            say("Unpacking the zip safely")
            skipped: list[str] = []
            try:
                root = extract_zip(zpath, Path(tmp) / "src", skipped)
            except IntakeError as exc:
                print(str(exc), file=sys.stderr)
                return 2
            label = root.name if root.name != "src" else zpath.stem
            if skipped:
                say(f"Skipped {len(skipped)} link(s) in the zip (links are never followed)")
            notes = [f"link in the zip skipped, never followed: {n}" for n in skipped]
        else:
            root, label = Path(a.target).resolve(), Path(a.target).resolve().name
            if not root.is_dir():
                print(f"not a folder or zip file: {root}", file=sys.stderr)
                return 2
        prof = profile.load(root)
        if not prof.present and not is_url and not a.target.lower().endswith(".zip") and profile.can_ask():
            profile.interactive_init(root)
            prof = profile.load(root)
        out = Path(a.out)
        try:
            out.mkdir(parents=True, exist_ok=True)
            (out / ".write-test").write_text("")
            (out / ".write-test").unlink()
        except OSError as exc:
            print(f"Cannot write the reports to {out.resolve()}: {exc.strerror}. Choose another folder with --out, "
                  "or (in Docker) run the container as your own user: --user \"$(id -u):$(id -g)\".", file=sys.stderr)
            return 2
        if a.target.lower().endswith(".zip"):
            from .app.intake import zip_fingerprint
            source = f"{Path(a.target).name} (SHA-256 starts {zip_fingerprint(Path(a.target))})"
        else:
            source = a.target if is_url else str(root)
        try:
            outcome = run_review(root, label, Path(a.out), prof,
                                 fail_at=Severity[a.fail_at] if a.fail_at else None, ai=not a.no_ai,
                                 ai_dry_run=a.ai_dry_run, extra_semgrep=a.semgrep_config, policies=Path(a.policies),
                                 progress=say, extra_notes=notes, heartbeat=120, source=source)
        except KeyboardInterrupt:
            print("\nReview stopped. No reports were written.", flush=True)
            import os
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)   # unpacked code never stays behind
            os._exit(130)

    c = outcome.counts
    print(f"code-reviewer: {outcome.verdict['title'].upper()}  "
          + "  ".join(f"{k} {c[k]}" for k in ("BLOCKER", "HIGH", "MED", "LOW")))
    for r in outcome.reasons:
        print(f"  - {r}")
    print(f"  summary:   {outcome.files['summary_html']}")
    print(f"  technical: {outcome.files['technical_html']}  (also .md, review.json, review.sarif)")
    if outcome.draft:
        print(f"  known issues: {outcome.draft} lists the open problems. Give each an owner and due date and save "
              f"it as {baseline.BASELINE_FILE} in the project to track them (BLOCKERs can't be parked).")
    return 0 if outcome.passed else 1


if __name__ == "__main__":
    sys.exit(main())
