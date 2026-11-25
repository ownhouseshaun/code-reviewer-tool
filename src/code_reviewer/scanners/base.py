"""Base class and helpers every scanner plug-in uses."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from ..models import ScannerResult, Status

# Folders never worth scanning: dependencies, build output, VCS data.
EXCLUDED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".mypy_cache", ".pytest_cache", ".tox", "site-packages", "vendor", ".next",
    "review-output",
}


OUTPUT_MARKER = ".code-reviewer-output"


def iter_files(root: Path, suffixes: tuple[str, ...] | None = None):
    for dirpath, dirnames, filenames in os.walk(root):
        # Skip dependency/build folders and any folder holding code-reviewer's own reports.
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS
                       and not (Path(dirpath) / d / OUTPUT_MARKER).exists()]
        for name in filenames:
            p = Path(dirpath) / name
            if suffixes is None or p.suffix.lower() in suffixes or name in suffixes:
                yield p


def rel(root: Path, path: str | Path) -> str:
    p = Path(path)
    if not p.is_absolute():
        p = root / p  # tools report paths relative to the folder they ran in, which is root
    try:
        return str(p.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def find_tool(name: str) -> str | None:
    """Look next to the running Python first (venv installs), then on PATH."""
    import sys
    local = Path(sys.executable).parent / name
    if local.exists():
        return str(local)
    return shutil.which(name)


def run(cmd: list[str], cwd: Path, timeout: int = 900) -> subprocess.CompletedProcess:
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)


class Scanner:
    name = "base"
    covers = ""
    tool: str | None = None  # executable needed; None = built in

    def applies(self, root: Path) -> bool:
        return True

    def scan(self, root: Path) -> ScannerResult:
        raise NotImplementedError

    def execute(self, root: Path) -> ScannerResult:
        if not self.applies(root):
            return ScannerResult(self.name, self.covers, Status.NOT_RUN, "not applicable to this project")
        if self.tool and not find_tool(self.tool):
            return ScannerResult(self.name, self.covers, Status.NOT_RUN, f"`{self.tool}` is not installed")
        try:
            return self.scan(root)
        except Exception as exc:  # a crashed scanner must never look like a clean one
            return ScannerResult(self.name, self.covers, Status.FAILED, f"{type(exc).__name__}: {exc}")
