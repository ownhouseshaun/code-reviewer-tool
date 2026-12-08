"""Static analysis: Semgrep with our own rule files, and Bandit for Python."""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from ..models import Finding, ScannerResult, Severity, Status
from .base import EXCLUDED_DIRS, Scanner, find_tool, iter_files, rel, run, tool_cmd

BINARY_SUFFIXES = {".pdf", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".zip", ".gz", ".woff", ".woff2", ".ttf",
                   ".mp3", ".mp4", ".webp", ".lockb", ".pyc", ".so", ".exe", ".bin", ".docx", ".xlsx"}
CODE_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".cs", ".rb", ".php")
LANG_OF = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
           ".go": "go", ".java": "java", ".cs": "csharp", ".rb": "ruby", ".php": "php"}


def rule_languages() -> set[str]:
    import re
    langs = set()
    for f in RULES_DIR.glob("*.yml"):
        for m in re.findall(r"languages:\s*\[([^\]]+)\]", f.read_text()):
            langs |= {x.strip() for x in m.split(",")}
    return langs

# Bandit checks that only say "review this call"; they stay visible but cannot block.
AUDIT_ONLY = {"B310", "B404", "B603", "B607"}

# Bandit gives only a one-line title and a CWE number. These say what each common finding means and how to fix
# it. B324's own title suggests usedforsecurity=False, which only silences the warning: for passwords the fix is a
# slow, salted hash, so the advice here says so.
BANDIT_ADVICE: dict[str, tuple[str, str]] = {
    "B105": ("A password or key appears to be written in the code. Anyone with a copy of the code has it.",
             "Read it from an environment variable or secret store; rotate it if it is real."),
    "B106": ("A password or key is passed to a function as a literal in the code.",
             "Read it from an environment variable or secret store; rotate it if it is real."),
    "B107": ("A function has a password or key as a default argument value.",
             "Remove the default and require the caller to supply it from configuration."),
    "B108": ("A fixed file name in a shared temporary folder (/tmp) can be guessed. Another user on the machine can "
             "create or link it first and read or replace the data.",
             "Use tempfile.mkstemp() or tempfile.TemporaryDirectory(), which create files with unpredictable names."),
    "B110": ("An error is caught and ignored (except: pass), so failures look like success.",
             "Log the exception, and re-raise where the operation matters."),
    "B112": ("An error is caught and the loop continues silently, so failures look like success.",
             "Log the exception before continuing."),
    "B113": ("An outgoing request has no timeout, so a slow or hostile server can hang the worker indefinitely.",
             "Pass timeout= to every requests call (for example timeout=10)."),
    "B201": ("The Flask debugger is enabled. It lets anyone who can reach the app run code on the server.",
             "Never pass debug=True in code; read it from an environment setting that is off in production."),
    "B301": ("pickle can run any code while loading. Loading data someone else controls gives them the server.",
             "Use JSON or another data-only format for anything that comes from outside."),
    "B303": ("MD5 and SHA-1 are broken: collisions can be made and passwords hashed with them are cracked quickly.",
             "For passwords use bcrypt or argon2; for integrity use SHA-256 or better."),
    "B304": ("A weak or broken cipher is used, so the data it protects can be read.",
             "Use AES-GCM or ChaCha20-Poly1305 from the cryptography library."),
    "B311": ("The random module is predictable. Tokens, codes or passwords made with it can be guessed.",
             "Use the secrets module (secrets.token_urlsafe, secrets.randbelow) for anything security-related."),
    "B324": ("MD5 and SHA-1 are broken: passwords hashed with them are cracked in seconds, and collisions can be "
             "made. Setting usedforsecurity=False only silences this warning; it does not make the hash safe.",
             "For passwords use bcrypt or argon2 (passlib, argon2-cffi); for integrity use SHA-256 or better. Use "
             "usedforsecurity=False only where the hash really has no security purpose, such as a cache key."),
    "B403": ("The pickle module is imported. Loading pickled data from outside lets the sender run code.",
             "Check every pickle.load/loads only reads data the application itself wrote; prefer JSON."),
    "B404": ("The subprocess module is imported. Commands built from outside data can run other commands.",
             "Pass commands as a list, never with shell=True, and never include unchecked outside data."),
    "B501": ("Certificate checking is turned off, so anyone on the network path can impersonate the server.",
             "Remove verify=False; point verify= at the internal CA bundle if needed."),
    "B506": ("yaml.load with an unsafe loader can create any Python object, which lets the sender run code.",
             "Use yaml.safe_load()."),
    "B602": ("A shell command is run with shell=True. Any outside data in it can add extra commands.",
             "Pass a list of arguments to subprocess.run without shell=True."),
    "B605": ("A command is run through the shell (os.system or similar). Outside data in it can add commands.",
             "Use subprocess.run with a list of arguments instead."),
    "B608": ("SQL is built from strings. If any part comes from a user they can read or change any data.",
             "Use placeholders and pass values separately (cursor.execute(\"... WHERE id = %s\", (id,)))."),
    "B104": ("The server listens on every network interface, so it can be reached from other machines.",
             "Bind to 127.0.0.1 unless it must be reachable, and put it behind the proper network controls."),
}

RULES_DIR = Path(__file__).resolve().parent.parent / "rules" / "semgrep"


class SemgrepScanner(Scanner):
    name = "semgrep"
    covers = "Insecure code patterns (injection, unsafe settings, TForge rules) in any language"
    tool = "semgrep"

    def __init__(self, extra_configs: list[str] | None = None, sensitive_routes: list[str] | None = None):
        # Registry packs (e.g. "p/default") need semgrep.dev; our own rules always work offline.
        self.configs = [str(RULES_DIR), *(extra_configs or [])]
        self.extra_count = len(extra_configs or [])
        if sensitive_routes:
            self.configs.append(_route_rule(sensitive_routes))

    def scan(self, root: Path) -> ScannerResult:
        # Pass files explicitly. Scanning "." makes Semgrep silently skip untracked files and anything its
        # default ignore list calls a test folder, then report success on 0 files.
        targets = [rel(root, p) for p in iter_files(root) if p.suffix.lower() not in BINARY_SUFFIXES]
        if not targets:
            return ScannerResult(self.name, self.covers, Status.NOT_RUN, "no files to scan")
        results, errors, scanned, timeouts = [], [], 0, []
        for i in range(0, len(targets), 400):
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
                out = Path(tmp.name)
            cmd = [*tool_cmd("semgrep"), "scan", "--json", "--metrics", "off", "--disable-version-check",
                   "--quiet", "--no-git-ignore", "--timeout", "120", "--output", str(out)]
            for c in self.configs:
                cmd += ["--config", c]
            proc = run(cmd + targets[i:i + 400], root)
            if proc.returncode not in (0, 1) or not out.read_text().strip():
                raise RuntimeError((proc.stderr or proc.stdout).strip()[-400:])
            data = json.loads(out.read_text())
            out.unlink()
            results += data.get("results", [])
            timeouts += (data.get("time") or {}).get("fixpoint_timeouts", []) or []
            errors += [e for e in data.get("errors", []) if e.get("level") == "error"]
            scanned += len(data.get("paths", {}).get("scanned", []))
        if scanned == 0 and any(True for _ in iter_files(root, CODE_SUFFIXES)):
            raise RuntimeError("Semgrep scanned 0 files although the project has code")
        findings, seen_ranges = [], {}
        # Where two rules report the same flaw on the same code, the stricter one is kept.
        rank = {"BLOCKER": 0, "CRITICAL": 0, "ERROR": 1, "HIGH": 1, "MED": 2, "WARNING": 2, "LOW": 3, "INFO": 3}
        results.sort(key=lambda r: rank.get(str((r["extra"].get("metadata") or {}).get("tforge-severity")
                                                or r["extra"].get("severity", "WARNING")).upper(), 2))
        for r in results:
            meta = r["extra"].get("metadata", {})
            rule = meta.get("report-as") or r["check_id"].split(".")[-1]
            start, end = r["start"]["line"], r["end"]["line"]
            # Deduplicate only when this finding overlaps a previously seen finding for the
            # same rule in the same file (identical or overlapping line ranges).  Two findings
            # on the same rule that happen to fall within the same 10-line block are distinct
            # if their code does not overlap.
            path_key = (rule, r["path"])
            overlap = any(s <= end and e >= start for s, e in seen_ranges.get(path_key, []))
            # Some rules describe a file-wide choice (a telemetry SDK, tokens kept in localStorage): one finding
            # per file, however many lines show it.
            if overlap or (meta.get("once-per-file") and path_key in seen_ranges):
                continue
            seen_ranges.setdefault(path_key, []).append((start, end))
            meta = r["extra"].get("metadata", {})
            sev = meta.get("tforge-severity") or r["extra"].get("severity", "WARNING")
            findings.append(Finding(
                rule_id=rule,
                severity=Severity.parse(sev),
                title=r["extra"]["message"].split("\n")[0],
                file=rel(root, r["path"]), line=r["start"]["line"], tool="semgrep",
                evidence=_snippet(root, r),
                why=meta.get("why", ""), fix=meta.get("fix", ""),
                category=meta.get("category", "security"),
                references=meta.get("references", []) + ([meta["owasp-llm"]] if meta.get("owasp-llm") else []),
                regulations=meta.get("regulations", []),
            ))
        # Data-flow analysis that ran out of time may have missed findings. Say so, per file, rather than
        # letting an incomplete analysis look complete.
        incomplete: dict[str, set[str]] = {}
        for to in timeouts:
            path = (to.get("location") or {}).get("path", "")
            m = re.search(r"first: [\w.-]*\.([A-Z][\w-]+)", to.get("message", ""))
            incomplete.setdefault(path, set()).add(m.group(1) if m else "data-flow rules")
        # A time limit depends on how busy the machine is, so it is a limit of this review, not an issue in the
        # project: it goes in the coverage section and never changes the counts.
        coverage = [f"{rel(root, path)}: data-flow analysis stopped at its time limit (rules: {', '.join(sorted(rules))}); "
                    "simpler pattern checks still ran" for path, rules in sorted(incomplete.items())]
        detail = f"{scanned} files scanned" + (f"; {len(errors)} could not be parsed" if errors else "")
        if incomplete:
            detail += f"; data-flow analysis incomplete in {len(incomplete)} file(s)"
        # Say plainly which code had no rules at all: "RAN" must not suggest coverage that isn't there.
        counts: dict[str, int] = {}
        for p in iter_files(root, CODE_SUFFIXES):
            counts[LANG_OF[p.suffix.lower()]] = counts.get(LANG_OF[p.suffix.lower()], 0) + 1
        uncovered = {l: n for l, n in counts.items() if l not in rule_languages()}
        if uncovered and self.extra_count == 0:
            detail += "; NO RULES YET for " + ", ".join(f"{l} ({n} files)" for l, n in sorted(uncovered.items()))
        return ScannerResult(self.name, self.covers, Status.RAN, detail, findings, coverage=coverage)


class BanditScanner(Scanner):
    name = "bandit"
    covers = "Python security issues (unsafe calls, weak crypto, shell injection)"
    tool = "bandit"

    def applies(self, root: Path) -> bool:
        return any(True for _ in iter_files(root, (".py",)))

    def scan(self, root: Path) -> ScannerResult:
        excludes = ",".join(f"./{d}" for d in EXCLUDED_DIRS) + ",./tests,./test"
        proc = run([*tool_cmd("bandit"), "-r", ".", "-f", "json", "-q", "-x", excludes], root)
        if not proc.stdout.strip():
            raise RuntimeError(proc.stderr.strip()[-300:])
        data = json.loads(proc.stdout)
        findings = []
        for r in data.get("results", []):
            sev = Severity.parse(r["issue_severity"])
            if r["test_id"] in AUDIT_ONLY:
                sev = Severity.LOW  # "look at this" hints, not flaws
            elif r["issue_confidence"] == "LOW" and sev > Severity.LOW:
                sev = Severity(sev - 1)  # low-confidence guesses don't get to block on their own
            # B301/B302 (pickle/marshal) and B506 (yaml.load unsafe) are RCE if request data reaches them;
            # B602 (subprocess shell=True) at high confidence means a variable is in the command → command injection.
            # Bandit cannot see data flow so it rates these medium/high; we know TForge never uses these safely.
            elif r["test_id"] in ("B301", "B302", "B506") and sev < Severity.BLOCKER:
                sev = Severity.BLOCKER
            elif r["test_id"] == "B602" and r["issue_confidence"] == "HIGH" and sev < Severity.BLOCKER:
                sev = Severity.BLOCKER
            cwe = f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe") else ""
            why, fix = BANDIT_ADVICE.get(r["test_id"], ("", ""))
            if not fix and r.get("more_info"):
                fix = f"Follow Bandit's guidance for this check: {r['more_info']}"
            findings.append(Finding(
                rule_id=f"BANDIT-{r['test_id']}", severity=sev, title=r["issue_text"],
                file=rel(root, r["filename"]), line=r["line_number"], tool="bandit",
                evidence=r.get("code", "").strip()[:300],
                why=f"{why} ({cwe})" if why and cwe else (why or cwe), fix=fix,
                references=[r.get("more_info", "")],
            ))
        return ScannerResult(self.name, self.covers, Status.RAN, "", findings)


def _snippet(root: Path, r: dict) -> str:
    """Semgrep OSS now returns 'requires login' instead of the code, so read the lines ourselves."""
    try:
        lines = (root / r["path"]).read_text(errors="replace").splitlines()
        return "\n".join(lines[r["start"]["line"] - 1:r["end"]["line"]])[:300].strip()
    except (OSError, IndexError):
        return ""


def _route_rule(routes: list[str]) -> str:
    """Project-specific sensitive routes from the profile become an extra no-login-check rule."""
    import re as _re
    alts = "|".join(_re.escape(r.strip().strip("/")) for r in routes if r.strip().strip("/"))
    rule = {"rules": [{
        "id": "TF-PROJECT-ROUTE-NO-AUTH", "languages": ["javascript", "typescript"], "severity": "ERROR",
        "message": "Route the project profile marks as sensitive has no login check",
        "patterns": [
            {"pattern-either": [{"pattern": "$APP.$M($PATH, async ($REQ, $RES) => {...})"},
                                {"pattern": "$APP.$M($PATH, ($REQ, $RES) => {...})"},
                                {"pattern": "$APP.$M($PATH, async function ($REQ, $RES) {...})"},
                                {"pattern": "$APP.$M($PATH, function ($REQ, $RES) {...})"}]},
            {"metavariable-regex": {"metavariable": "$M", "regex": "^(get|post|put|patch|delete|all)$"}},
            {"metavariable-regex": {"metavariable": "$PATH", "regex": f"^['\"`]/({alts})(/|['\"`?])"}},
        ],
        "metadata": {"tforge-severity": "BLOCKER", "category": "authorization", "regulations": ["POPIA-19"],
                     "why": "The project profile lists this route as sensitive, and its handler has no "
                            "authentication middleware.",
                     "fix": "Add the auth middleware to the route or its router."},
    }]}
    import yaml
    f = tempfile.NamedTemporaryFile("w", suffix=".yml", prefix="cr-project-rules-", delete=False)
    yaml.safe_dump(rule, f)
    f.close()
    return f.name
