"""Built-in project checks that need no external tool. Several come straight from the manager's review."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, ScannerResult, Severity, Status
from .base import Scanner, iter_files, rel

CODE_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".cs", ".rb", ".php")
LARGE_FILE_LINES = 1500
SA_ID = re.compile(r"(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{4}[01][89]\d(?!\d)")
NO_TEXT = {".pdf", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".zip", ".gz", ".woff", ".woff2", ".ttf", ".lock",
           ".lockb", ".svg", ".pyc", ".mp4", ".webp"}


def _luhn(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


class HygieneScanner(Scanner):
    name = "project-hygiene"
    covers = "Committed .env files, .gitignore gaps, missing tests, oversized files, containers running as root"

    def scan(self, root: Path) -> ScannerResult:
        f: list[Finding] = []
        files = list(iter_files(root))

        for p in files:
            if re.fullmatch(r"\.env(\..+)?", p.name) and not p.name.endswith((".example", ".sample", ".template")):
                f.append(Finding(
                    "HYG-ENV-COMMITTED", Severity.BLOCKER, f"Environment file {p.name} is in the repository",
                    rel(root, p), None, "built-in", evidence=p.name,
                    why="Environment files usually hold live credentials and get copied with the code.",
                    fix="Delete it from the repo and git history, rotate what it held, add it to .gitignore.",
                    category="secrets"))

        gi = root / ".gitignore"
        ignored = gi.read_text(errors="replace") if gi.exists() else ""
        if not re.search(r"^\s*\.env\b", ignored, re.M):
            f.append(Finding(
                "HYG-GITIGNORE-ENV", Severity.MED, ".gitignore does not exclude .env files",
                ".gitignore", None, "built-in",
                why="Without it, one careless `git add .` commits local secrets.",
                fix="Add `.env` and `.env.*` (keep `!.env.example`).", category="secrets"))

        code = [p for p in files if p.suffix in CODE_SUFFIXES]
        tests = [p for p in code if re.search(r"(^|/)(tests?|__tests__|spec)(/|$)|((^|/)test_|_test\.|\.test\.|\.spec\.)",
                                               rel(root, p))]
        if code and not tests:
            f.append(Finding(
                "HYG-NO-TESTS", Severity.HIGH, "The project has no automated tests",
                ".", None, "built-in", evidence=f"{len(code)} code files, 0 test files",
                why="With no tests there is no executable statement of what the code must do, "
                    "so security fixes and AI-generated changes can't be checked.",
                fix="Start with tests for the riskiest code: login, permissions, the AI provider guard.",
                category="quality"))

        for p in code:
            try:
                n = sum(1 for _ in p.open(errors="replace"))
            except OSError:
                continue
            if n > LARGE_FILE_LINES:
                f.append(Finding(
                    "HYG-LARGE-FILE", Severity.LOW, f"{n:,} lines in one file", rel(root, p), None, "built-in",
                    why="Very large files mix concerns and are hard to review properly.",
                    fix="Split data access, business logic and UI into separate modules.", category="quality"))

        for p in files:
            if p.suffix.lower() in NO_TEXT:
                continue
            try:
                text = p.read_text(errors="strict")
            except (OSError, UnicodeDecodeError):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                for m in SA_ID.finditer(line):
                    if _luhn(m.group()):
                        f.append(Finding(
                            "PII-SA-ID-NUMBER", Severity.HIGH, "Valid South African ID number written in a file",
                            rel(root, p), n, "built-in", evidence=m.group()[:6] + "*******",
                            why="It passes the ID checksum, so it may identify a real person. In code or seed data it "
                                "spreads to every copy of the repository.",
                            fix="Replace it with a generated number that fails the checksum, or load real data only "
                                "from the protected database.",
                            category="privacy", regulations=["POPIA-19", "POPIA-10"]))

        locks = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "npm-shrinkwrap.json"}
        for pkg in (p for p in files if p.name == "package.json"):
            if not any((pkg.parent / l).exists() for l in locks):
                f.append(Finding(
                    "DEP-NO-LOCKFILE", Severity.MED, "JavaScript dependencies have no lock file",
                    rel(root, pkg), None, "built-in", evidence=rel(root, pkg),
                    why="Without a lock file every install can pull different versions, and the dependencies "
                        "cannot be checked for known vulnerabilities.",
                    fix="Run `npm install` and commit package-lock.json (or the yarn/pnpm equivalent).",
                    category="dependencies"))

        for p in files:
            if p.name == "Dockerfile" or p.name.startswith("Dockerfile."):
                text = p.read_text(errors="replace")
                users = re.findall(r"^\s*USER\s+(\S+)", text, re.M | re.I)
                if not users or users[-1] in ("root", "0"):
                    f.append(Finding(
                        "HYG-DOCKER-ROOT", Severity.MED, "Container runs as root", rel(root, p), None, "built-in",
                        why="If the app is broken into, the attacker gets root inside the container.",
                        fix="Add a non-root user and a `USER` line near the end.", category="configuration"))
        return ScannerResult(self.name, self.covers, Status.RAN, "", f)
