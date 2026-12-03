"""Built-in project checks that need no external tool. Several come straight from the manager's review."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, ScannerResult, Severity, Status
from .base import Scanner, iter_files, rel

CODE_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".cs", ".rb", ".php")
LARGE_FILE_LINES = 1500
# Visa, Mastercard (51-55 and 2221-2720), Amex, Discover; checked with the Luhn checksum before reporting.
CARD = re.compile(r"(?<![\d.])(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}|"
                  r"3[47]\d{13}|6(?:011|5\d\d)\d{12})(?![\d.])")
# The card schemes' published test numbers are meant to be in test code.
TEST_CARDS = {"4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556", "5555555555554444",
              "5105105105105100", "5200828282828210", "2223003122003222", "378282246310005", "371449635398431",
              "6011111111111117", "6011000990139424", "4000000000000002", "4000000000009995"}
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

        large = []
        for p in code:
            try:
                n = sum(1 for _ in p.open(errors="replace"))
            except OSError:
                continue
            if n > LARGE_FILE_LINES and not TEST_OR_SEED.search(rel(root, p)):
                large.append((n, rel(root, p)))
        if large:  # one entry for the whole project: it is one maintainability point, not one per file
            large.sort(reverse=True)
            f.append(Finding(
                "HYG-LARGE-FILE", Severity.LOW,
                f"{len(large)} file(s) over {LARGE_FILE_LINES:,} lines" if len(large) > 1 else f"{large[0][0]:,} lines in one file",
                large[0][1], None, "built-in",
                evidence="; ".join(f"{r} ({n:,} lines)" for n, r in large[:8]) + (" ..." if len(large) > 8 else ""),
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
                for m in CARD.finditer(line):
                    if _luhn(m.group()) and m.group() not in TEST_CARDS:
                        f.append(Finding(
                            "PII-CARD-NUMBER", Severity.HIGH, "Valid payment card number written in a file",
                            rel(root, p), n, "built-in", evidence=m.group()[:4] + "********" + m.group()[-4:],
                            why="It passes the card checksum and has a real card prefix. Storing card numbers in code, "
                                "seed data or logs breaks PCI DSS and exposes the card holder.",
                            fix="Remove it and rotate anything it was used for. Tests should use the card schemes' "
                                "published test numbers (e.g. 4242 4242 4242 4242).",
                            category="privacy", regulations=["POPIA-19", "PCI-3"]))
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

        f += _data_files(root, files)

        locks = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "npm-shrinkwrap.json"}
        root_r = root.resolve()
        for pkg in (p for p in files if p.name == "package.json"):
            # A workspace (monorepo) has one lock file at the top that covers every package under it.
            parents = [d for d in [pkg.parent.resolve(), *pkg.parent.resolve().parents] if d == root_r or root_r in d.parents]
            if not any((d / l).exists() for d in parents for l in locks):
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
                froms = [(i, ln) for i, ln in enumerate(text.splitlines(), 1) if re.match(r"\s*FROM\s", ln, re.I)]
                if froms and BUILD_IMAGE.search(froms[-1][1]):
                    f.append(Finding(
                        "HYG-DOCKER-BUILD-IMAGE", Severity.MED, "The running container is a full build image",
                        rel(root, p), froms[-1][0], "built-in", evidence=froms[-1][1].strip()[:80],
                        why="The final image still has the compiler, package tools and source code, so anyone who gets "
                            "into the container has far more to work with, and there is much more software to patch.",
                        fix="Build in one stage and copy only the program into a small runtime image (distroless, "
                            "alpine, or scratch for Go), as a non-root user.",
                        category="configuration", regulations=["ISO27001-A.8.9"]))
                cmds = [(i, ln) for i, ln in enumerate(text.splitlines(), 1) if re.match(r"\s*(CMD|ENTRYPOINT)\b", ln, re.I)]
                if cmds and DEV_SERVER.search(cmds[-1][1]):
                    f.append(Finding(
                        "HYG-DOCKER-DEV-SERVER", Severity.HIGH, "Container starts the development server",
                        rel(root, p), cmds[-1][0], "built-in", evidence=cmds[-1][1].strip()[:80],
                        why="Development servers (Django runserver, flask run, --reload, next dev, nodemon) are not "
                            "built for real traffic: they are slow, can show debug pages and reload code, and their "
                            "authors say never to use them in production.",
                        fix="Start a production server (gunicorn or uvicorn without --reload, next start, node).",
                        category="configuration", regulations=["ISO27001-A.8.9"]))
        return ScannerResult(self.name, self.covers, Status.RAN, "", f)


BUILD_IMAGE = re.compile(r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(?:docker\.io/)?(?:library/)?(golang|rust|maven|gradle|"
                         r"mcr\.microsoft\.com/dotnet/sdk|eclipse-temurin:[^\s]*jdk|openjdk:[^\s]*jdk)[:@\s]")
DEV_SERVER = re.compile(r"(?i)\brunserver\b|flask[\"',\s]+run\b|--reload\b|\bnext[\"',\s]+dev\b|"
                        r"\bnpm[\"',\s]+run[\"',\s]+dev\b|\bnodemon\b|\bvite[\"',\s]*$")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
SAFE_EMAIL_DOMAIN = re.compile(r"(?i)@([\w-]+\.)*(example\.(com|org|net)|test|invalid|localhost|example)$|"
                               r"@(noreply|no-reply)\.|@users\.noreply\.github\.com$")
DUMP_SUFFIXES = (".sql", ".dump", ".bak", ".sqlite", ".sqlite3", ".db", ".csv", ".xlsx", ".xls", ".parquet", ".jsonl")
TEST_OR_SEED = re.compile(r"(?i)(^|/)(tests?|__tests__|spec|fixtures?|seeds?|seed_data|mock|mocks|sample[_-]?data|"
                          r"snapshots?|__snapshots__)(/|$)|(seed|fixture|mock|sample)[^/]*\.\w+$|"
                          r"\.(expected|snap)\.\w+$|\.(spec|test)\.\w+$")


def _data_files(root: Path, files: list[Path]) -> list[Finding]:
    """Committed data dumps (ISO 27001 A.8.12) and real-looking personal data in test or seed data (A.8.33)."""
    out: list[Finding] = []
    for p in files:
        r = rel(root, p)
        if "/fixtures/vulnerable_app/" in f"/{r}":
            continue
        name = p.name.lower()
        try:
            size = p.stat().st_size
        except OSError:
            continue
        if name.endswith(DUMP_SUFFIXES) and size > 0:
            head = ""
            if name.endswith((".sql", ".csv", ".jsonl", ".dump")):
                try:
                    head = p.read_text(errors="replace")[:200_000]
                except OSError:
                    head = ""
            rows = len(re.findall(r"(?im)^\s*insert\s+into\b", head)) if name.endswith((".sql", ".dump")) else \
                head.count("\n")
            people = len({m.group() for m in EMAIL.finditer(head) if not SAFE_EMAIL_DOMAIN.search(m.group())})
            binary = name.endswith((".bak", ".sqlite", ".sqlite3", ".db", ".xlsx", ".xls", ".parquet"))
            is_schema_only = name.endswith(".sql") and rows == 0
            # Recorded test snapshots and fixtures are expected in a repository; only real-looking people make them a leak.
            if TEST_OR_SEED.search(r) and not people and not binary:
                continue
            if binary or people or rows > 20:
                out.append(Finding(
                    "DATA-DUMP-COMMITTED", Severity.HIGH if (people or binary) else Severity.MED,
                    f"Data file committed to the repository ({p.suffix.lstrip('.')}"
                    + (f", {people} real-looking email addresses" if people else "") + ")",
                    r, None, "built-in", evidence=f"{size:,} bytes" + (f", {rows} rows" if rows else ""),
                    why="Database exports and data files in a repository are copied to every clone, backup and CI "
                        "runner, outside the access controls of the real database.",
                    fix="Remove the file from the repository and its history, and keep data in the protected database. "
                        "Use small generated samples for tests.",
                    category="privacy", regulations=["POPIA-19", "ISO27001-A.8.12", "ISO27001-A.8.33"]))
            elif not is_schema_only:
                continue
        if TEST_OR_SEED.search(r) and p.suffix.lower() in (".py", ".js", ".ts", ".json", ".yaml", ".yml", ".sql", ".csv"):
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            emails = sorted({m.group() for m in EMAIL.finditer(text) if not SAFE_EMAIL_DOMAIN.search(m.group())})
            if len(emails) >= 3:
                out.append(Finding(
                    "PII-IN-TEST-DATA", Severity.MED,
                    f"Real-looking personal data in test or seed data ({len(emails)} email addresses)",
                    r, None, "built-in", evidence=", ".join(e.split("@")[0][:2] + "***@" + e.split("@")[1] for e in emails[:4]),
                    why="Test and seed data is copied freely and protected less than production. Real people's details "
                        "there are personal information under POPIA, used for a purpose they did not agree to.",
                    fix="Replace with generated data on reserved domains such as example.com.",
                    category="privacy", regulations=["POPIA-19", "POPIA-10", "ISO27001-A.8.33"]))
    return out
