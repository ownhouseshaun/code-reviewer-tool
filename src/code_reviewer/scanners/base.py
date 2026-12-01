"""Base class and helpers every scanner plug-in uses."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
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


# Scanners that are Python packages. In the packaged apps there is no separate Python, so the app's own
# console executable runs them: `code-reviewer --tool semgrep ...` (see tooldispatch.py).
PYTHON_TOOLS = {"semgrep", "bandit", "pip-audit", "detect-secrets"}


def _frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def tool_cmd(name: str) -> list[str] | None:
    """How to run a scanner here, or None if it is not available."""
    exe = ".exe" if os.name == "nt" else ""
    if _frozen():
        app_dir = Path(sys.executable).parent
        if name in PYTHON_TOOLS:
            console = app_dir / f"code-reviewer{exe}"
            return [str(console), "--tool", name] if console.exists() else None
        bundled = app_dir / "tools" / f"{name}{exe}"   # gitleaks and trivy ship inside the installers
        if bundled.exists():
            return [str(bundled)]
        found = shutil.which(name)
        return [found] if found else None
    local = Path(sys.executable).parent / f"{name}{exe}"   # installed next to this Python (virtualenv)
    if local.exists():
        return [str(local)]
    found = shutil.which(name)
    return [found] if found else None


def find_tool(name: str) -> str | None:
    cmd = tool_cmd(name)
    return cmd[0] if cmd else None


def run(cmd: list[str], cwd: Path, timeout: int = 900) -> subprocess.CompletedProcess:
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
           "PYTHONUTF8": "1"}
    extra = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}  # no console flashes
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env,
                          encoding="utf-8", errors="replace", **extra)


class Scanner:
    name = "base"
    covers = ""
    tool: str | None = None  # executable needed; None = built in
    # Set to True on scanners where a missing tool is a coverage gap, not a graceful skip.
    # When True and the tool is absent, execute() returns FAILED (Incomplete) instead of NOT_RUN (silent).
    tool_required = False

    def applies(self, root: Path) -> bool:
        return True

    def scan(self, root: Path) -> ScannerResult:
        raise NotImplementedError

    def not_applicable_reason(self, root: Path) -> str:
        return "not applicable to this project"

    def execute(self, root: Path) -> ScannerResult:
        if not self.applies(root):
            return ScannerResult(self.name, self.covers, Status.NOT_RUN, self.not_applicable_reason(root))
        if self.tool and not tool_cmd(self.tool):
            if self.tool_required:
                # The scanner applies to this project but its tool is missing.  A silent NOT_RUN looks like a clean
                # pass; return FAILED so the gate marks the review Incomplete.
                return ScannerResult(self.name, self.covers, Status.FAILED, f"`{self.tool}` is not installed")
            return ScannerResult(self.name, self.covers, Status.NOT_RUN, f"`{self.tool}` is not installed")
        try:
            return self.scan(root)
        except Exception as exc:  # a crashed scanner must never look like a clean one
            return ScannerResult(self.name, self.covers, Status.FAILED, f"{type(exc).__name__}: {exc}")
