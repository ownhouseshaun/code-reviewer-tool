"""Committed passwords, keys and tokens: gitleaks (also scans git history) and detect-secrets, both when installed."""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from ..models import Finding, ScannerResult, Severity, Status
from .base import (EXCLUDED_DIRS, SAFE_LOG_OPTS, Scanner, find_tool, git_history_here, rel, run,
                   safe_git_env, tool_cmd)

WHY = (
    "Anyone who can read the repository, or any old copy of it, can use this credential. "
    "Deleting it in a later commit does not help: it stays in git history."
)
FIX = (
    "Rotate the credential now, then move it to a secret store or an environment file outside the repo "
    "(for example a root-only systemd EnvironmentFile). Treat deploy files such as render.yaml, "
    "docker-compose.yml and CI configs as secret-bearing too."
)


def _mask(s: str) -> str:
    """The line with the value hidden. A `NAME = value` line keeps its name so the reader can find the setting;
    anything else is hidden completely: even its first characters can be part of the credential (AKIA..., ghp_...)."""
    s = s.strip()
    m = ASSIGNMENT.match(s)
    if m and m.group(3).strip() and _safe_name(m.group(1)):
        value = m.group(3).strip()
        return f"{m.group(1)}{m.group(2)}[REDACTED:SECRET] ({len(value)} characters)"
    return f"[REDACTED:SECRET] ({len(s)} characters)"


def _safe_name(name: str) -> bool:
    """Only an ordinary setting name is shown (JWT_SECRET, smtp.password). Anything that could itself be part of a
    credential (AKIA..., ghp_..., long or number-heavy strings) is masked with the rest."""
    bare = name.removeprefix("export").strip().strip("\"'")
    return (len(bare) <= 40 and not re.search(r"\d{3,}", bare)
            and bool(re.search(r"key|secret|token|pass|pwd|auth|api|credential|private|jwt|dsn|url|conn|salt|"
                               r"cert|sign|session|cookie|webhook|access", bare, re.I)))


# NAME = value, NAME: value, export NAME=value, "name": "value". The name is letters, digits, _ . - only.
ASSIGNMENT = re.compile(r'^((?:export\s+)?["\']?[A-Za-z_][\w.-]{0,60}["\']?)(\s*[:=]\s*)(.*)$')


class SecretsScanner(Scanner):
    name = "secrets"
    covers = "Passwords, API keys and tokens committed to the code or its git history"

    def scan(self, root: Path) -> ScannerResult:
        # Both run when both are installed: each misses secrets the other finds (gitleaks reads git history;
        # detect-secrets catches high-entropy values gitleaks has no rule for). No single check is trusted alone.
        parts = []
        if find_tool("gitleaks"):
            parts.append(self._gitleaks(root))
        if find_tool("detect-secrets"):
            parts.append(self._detect_secrets(root))
        if not parts:
            return ScannerResult(self.name, self.covers, Status.NOT_RUN,
                                 "neither gitleaks nor detect-secrets is installed")
        findings, seen = [], set()
        for part in parts:
            for f in part.findings:
                if (f.file, f.line) not in seen:  # the same secret found by both: reported once
                    seen.add((f.file, f.line))
                    findings.append(f)
        notes = [p.detail for p in parts if p.detail]
        if not find_tool("gitleaks"):
            notes.insert(0, "gitleaks not installed: used detect-secrets only (current files, no git history)")
        elif not find_tool("detect-secrets"):
            notes.insert(0, "detect-secrets not installed: used gitleaks only")
        return ScannerResult(self.name, self.covers, Status.RAN, "; ".join(notes), findings)

    def _gitleaks(self, root: Path) -> ScannerResult:
        findings: list[Finding] = []
        suppressed: list[str] = []
        no_history = git_history_here(root)
        has_git = not no_history
        # History is read with every way of making git run a program switched off (see safe_git_env).
        modes = [["git", str(root), "--log-opts", f"{SAFE_LOG_OPTS} --full-history --all --diff-filter=tuxdb"]] \
            if has_git else []
        modes.append(["dir", str(root)])
        seen: set[tuple] = set()
        for mode in modes:
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
                out = tmp.name
            cmd = [*tool_cmd("gitleaks"), *mode, "--report-format", "json", "--report-path", out,
                   "--redact", "--no-banner", "--exit-code", "0"]
            proc = run(cmd, root, env=safe_git_env(root))
            report = Path(out)
            if proc.returncode not in (0, 1) or not report.exists():
                report.unlink(missing_ok=True)
                msg = re.sub(r"\x1b\[[0-9;]*m", "", proc.stderr or proc.stdout or "").strip()
                raise RuntimeError(f"gitleaks {mode[0]} could not run: {msg[-300:] or f'exit code {proc.returncode}'}")
            items = json.loads(report.read_text() or "[]")
            report.unlink(missing_ok=True)
            for item in items:
                key = (item.get("RuleID"), item.get("File"), item.get("StartLine"))
                # Folders the review never reads (node_modules, .venv, __pycache__ ...) are skipped here too, as
                # detect-secrets skips them: compiled caches repeat the source, and installed libraries are not the
                # project's code. Committed history is still scanned in full (git mode never contains them).
                if key in seen or (not item.get("Commit") and
                                   set(Path(rel(root, item.get("File", ""))).parts[:-1]) & EXCLUDED_DIRS):
                    continue
                seen.add(key)
                text = ""
                if not item.get("Commit"):
                    text = _line(root / item.get("File", ""), item.get("StartLine"))
                    reason = _placeholder_secret(text) or _file_hash(text)
                    if reason:
                        suppressed.append(f"{rel(root, item.get('File', ''))}:{item.get('StartLine')} ({reason})")
                        continue
                commit = item.get("Commit", "")
                where = f" (in git history, commit {commit[:8]})" if commit else ""
                findings.append(Finding(
                    rule_id=f"SECRET-{item.get('RuleID', 'generic')}",
                    severity=Severity.BLOCKER,
                    title=f"Committed secret: {item.get('Description', 'credential')}{where}",
                    file=rel(root, item.get("File", "")), line=item.get("StartLine"),
                    # In current files show the setting with its value masked; gitleaks' own redacted match is
                    # often the bare word REDACTED (when the whole match is the key), which tells the reader nothing.
                    tool="gitleaks", evidence=_mask(text) if not commit and text else item.get("Match", "")[:160],
                    why=WHY, fix=FIX,
                    category="secrets",
                ))
        detail = "scanned current files and full git history" if has_git else \
            f"scanned current files; git history not scanned ({no_history})"
        if suppressed:
            detail += f"; {len(suppressed)} likely false alarm(s) set aside: {'; '.join(suppressed)}"
        return ScannerResult(self.name, self.covers, Status.RAN, detail, findings)

    def _detect_secrets(self, root: Path) -> ScannerResult:
        exclude = "|".join(sorted(EXCLUDED_DIRS))
        # --no-verify: by default detect-secrets "verifies" some secrets by sending them to the service they belong
        # to (e.g. posting to a Slack webhook) and drops any the service rejects. That sends the reviewed code's
        # secrets to third parties, and a secret that fails today's check is still a committed credential.
        proc = run([*tool_cmd("detect-secrets"), "scan", "--no-verify", "--all-files", "--exclude-files",
                    rf"(^|/)({exclude})/", "."], root)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip()[:300])
        data = json.loads(proc.stdout)
        findings, suppressed = [], []
        for path, items in data.get("results", {}).items():
            for item in items:
                line_text = _line(root / path, item.get("line_number"))
                reason = _false_positive(root / path, item, line_text)
                if reason:
                    suppressed.append(f"{path}:{item.get('line_number')} ({reason})")
                    continue
                findings.append(Finding(
                    rule_id="SECRET-" + item["type"].lower().replace(" ", "-"),
                    severity=Severity.BLOCKER,
                    title=f"Committed secret: {item['type']}",
                    file=path, line=item.get("line_number"), tool="detect-secrets",
                    evidence=_mask(line_text), why=WHY, fix=FIX, category="secrets",
                ))
        detail = f"{len(suppressed)} likely false alarm(s) set aside: {'; '.join(suppressed)}" if suppressed else ""
        return ScannerResult(self.name, self.covers, Status.RAN, detail, findings)


PLACEHOLDERS = re.compile(r"(?i)^(bad|fake|dummy|test|example|sample|changeme|placeholder|xxx+|your[-_]?|<|\$\{|\{\{|os\.environ|process\.env)")


SEQUENCES = ("a1b2c3", "abc123", "123456", "abcdef", "xxxxxx", "000000", "111111", "deadbeef", "changeme",
             "change-me", "change_me", "replace-me", "replace_me",
             "example", "placeholder", "your_", "your-", "dummy", "fake", "sample", "redacted")


def _placeholder_secret(line: str) -> str:
    """An obviously made-up value (counting patterns, 'example', 'fake'): set aside and listed, never hidden."""
    values = re.findall(r"""[=:]\s*["'`]?([A-Za-z0-9_\-./+]{8,})""", line)
    low = [v.lower() for v in values]
    hit = next((s for v in low for s in SEQUENCES if s in v), None)
    return f"made-up value containing '{hit}'" if hit else ""


def _false_positive(path: Path, item: dict, line: str) -> str:
    """Only obvious non-secrets are set aside, and every one is listed in the report."""
    kind = item.get("type", "")
    if kind == "Private Key":
        # A real key has its base64 body on the following lines; a detection regex or docs do not.
        try:
            lines = path.read_text(errors="replace").splitlines()
            nxt = lines[item.get("line_number", 1)] if item.get("line_number", 0) < len(lines) else ""
        except OSError:
            return ""
        if not re.fullmatch(r"[A-Za-z0-9+/=]{40,}", nxt.strip()):
            return "key header with no key body, e.g. a detection pattern"
    if kind == "Secret Keyword":
        values = re.findall(r"[=:]\s*[\"']([^\"']*)[\"']", line)
        if values and all(len(v) < 8 or PLACEHOLDERS.match(v) for v in values):
            return f"placeholder value {values[0]!r}"
        if values and all(len(v.split()) >= 4 for v in values):
            return "the value is a sentence of text, not a credential"
    if kind == "Hex High Entropy String" and path.name == ".code-reviewer-baseline.json" \
            and re.fullmatch(r'\s*"fingerprint"\s*:\s*"[0-9a-f]{16}",?\s*', line):
        return "a finding's fingerprint in the accepted-findings file, not a credential"
    if kind == "Basic Auth Credentials":
        # user:password@host in a connection address: only the password part decides (change-me in .env.example).
        pw = re.search(r"://[^:/\s'\"@]+:([^@\s'\"]+)@", line)
        if pw and any(s in pw.group(1).lower() for s in SEQUENCES):
            return f"placeholder password {pw.group(1)!r} in a connection address"
    return ""


FILE_HASH = re.compile(r"""^\s*["']?[\w./-]+\.[A-Za-z]{1,5}["']?\s*:\s*["']?(?:sha(?:1|256|512)[-:])?([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})["']?\s*,?\s*$""")


def _file_hash(line: str) -> str:
    """`api-gateway.md: 3f2a...`: a file name mapped to its content hash (translation and cache manifests).
    The name contains 'api' or 'token', which is what the generic rule keys on; the value is a digest, not a key."""
    return "a file name mapped to its content hash, not a credential" if FILE_HASH.match(line) else ""


def _line(path: Path, n: int | None) -> str:
    try:
        return path.read_text(errors="replace").splitlines()[(n or 1) - 1]
    except (OSError, IndexError):
        return ""
