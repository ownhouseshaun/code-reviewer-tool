"""Runs reviews in the background so the app stays responsive. One review at a time per app instance."""

from __future__ import annotations

import queue
import shutil
import tempfile
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import yaml

from .. import profile as profile_mod
from ..engine import run_review
from . import intake
from .store import Store


@dataclass
class Job:
    rid: str
    pid: str
    kind: str            # held (code kept by held.py) | zip | folder | git
    value: str           # held id, zip path on disk, folder path or URL
    ref: str | None = None
    ai: bool = True
    label: str = ""      # what the user gave: zip file name, repository link or folder


def profile_from_text(text: str) -> profile_mod.Profile:
    """Profiles kept by the app are loaded through the same code as a project's .code-reviewer.yml."""
    with tempfile.TemporaryDirectory() as d:
        Path(d, profile_mod.PROFILE_FILE).write_text(text)
        return profile_mod.load(Path(d))


def validate_profile_text(text: str) -> list[str]:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"The profile is not valid YAML: {exc}"]
    if not isinstance(raw, dict):
        return ["The profile must be a set of fields (see the template)."]
    return profile_from_text(text).problems


class Worker:
    def __init__(self, store: Store, ai_settings: Callable[[], dict | None],
                 git_token: Callable[[str], str | None] = lambda _host: None, held=None):
        self.store, self.ai_settings, self.git_token, self.held = store, ai_settings, git_token, held
        self.q: queue.Queue[Job] = queue.Queue()
        threading.Thread(target=self._loop, daemon=True, name="review-worker").start()

    def submit(self, job: Job) -> None:
        self.q.put(job)

    def _loop(self) -> None:
        while True:
            job = self.q.get()
            try:
                self._run(job)
            except Exception as exc:  # keep the worker alive; record what happened
                self.store.update_run(job.rid, state="error", error=f"{type(exc).__name__}: {exc}",
                                      log_line="Internal error; see the app log.")
                traceback.print_exc()
            finally:
                self.q.task_done()

    def _run(self, job: Job) -> None:
        log = lambda m: self.store.update_run(job.rid, log_line=m)  # noqa: E731
        self.store.update_run(job.rid, state="running")
        work = Path(tempfile.mkdtemp(prefix="cr-app-"))
        try:
            try:
                skipped: list[str] = []
                kind, value, ref, typed_token = job.kind, job.value, job.ref, None
                if kind == "held":
                    meta = self.held.get(job.value) if self.held else None
                    if not meta:
                        raise intake.IntakeError("The kept code has been deleted (it is kept for one hour). "
                                                 "Upload it or give the repository link again.")
                    kind, ref, typed_token = meta["kind"], meta["ref"], self.held.token(job.value)
                    value = str(self.held.open_zip(job.value, work / "code.zip")) if kind == "zip" else meta["value"]
                if kind == "zip":
                    fingerprint = intake.zip_fingerprint(Path(value))
                    log(f"Unpacking the zip safely (SHA-256 starts {fingerprint})")
                    root = intake.extract_zip(Path(value), work / "src", skipped)
                    if skipped:
                        log(f"Skipped {len(skipped)} link(s) in the zip (links are never followed): "
                            + ", ".join(skipped[:5]) + (" ..." if len(skipped) > 5 else ""))
                elif kind == "git":
                    from urllib.parse import urlparse
                    token = typed_token or self.git_token((urlparse(value).hostname or "").lower())
                    log("Fetching the repository" + (" (using the token given for this review)" if typed_token
                                                     else " (using the saved access token)" if token else ""))
                    root = intake.clone_repo(value, ref, work / "src", token)
                else:
                    root = intake.check_folder(value)
            except intake.IntakeError as exc:
                self.store.update_run(job.rid, state="error", error=str(exc), log_line=str(exc))
                return
            prof = profile_from_text(self.store.profile_text(job.pid))
            name = self.store.project(job.pid)["name"]
            notes = [f"link in the uploaded zip skipped, never followed: {s}" for s in skipped]
            outcome = run_review(root, name, self.store.report_dir(job.rid), prof, ai=job.ai,
                                 ai_settings=self.ai_settings(), progress=log, extra_notes=notes,
                                 heartbeat=120, source=(job.label or job.value)
                                 + (f" (SHA-256 starts {fingerprint})" if kind == "zip" else ""))
            self.store.touch(job.pid)
            self.store.update_run(job.rid, state="done", outcome={
                "passed": outcome.passed, "reasons": outcome.reasons, "counts": outcome.counts,
                "ai": outcome.ai_status, "stage": outcome.stage, "draft": bool(outcome.draft),
                "verdict": outcome.verdict, "groups": outcome.groups})
        finally:
            if job.kind == "zip":
                Path(job.value).unlink(missing_ok=True)
            shutil.rmtree(work, ignore_errors=True)  # unpacked code never stays; only the encrypted copy, for an hour
