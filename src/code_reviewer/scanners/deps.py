"""Known vulnerabilities in third-party libraries, and container/IaC checks via Trivy."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from ..models import Finding, ScannerResult, Severity, Status
from .base import Scanner, find_tool, iter_files, rel, run, tool_cmd

# Trivy Dockerfile checks that are good practice but not security risks.
TRIVY_HYGIENE_ONLY = {"DS-0029", "DS-0026", "DS-0017", "DS-0013", "DS-0005", "DS-0001"}

DEP_FIX = "Upgrade to a fixed version, or record why the vulnerable code path is not reachable."


def _cvss_to_severity(score: float | None) -> Severity:
    if score is None:
        return Severity.HIGH  # unknown scores are treated as serious until someone looks
    if score >= 9.0:
        return Severity.BLOCKER
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MED
    return Severity.LOW


class PipAuditScanner(Scanner):
    name = "pip-audit"
    covers = "Known vulnerabilities in Python dependencies (PyPI advisory data)"
    tool = "pip-audit"
    LOCKS = ("uv.lock", "poetry.lock", "pdm.lock")

    def _sources(self, root: Path) -> list[Path]:
        """requirements*.txt files, and pyproject.toml files (with their lock file when there is one)."""
        return [p for p in iter_files(root)
                if re.fullmatch(r"requirements.*\.txt", p.name) or p.name == "pyproject.toml"]

    def applies(self, root: Path) -> bool:
        return bool(self._sources(root))

    def not_applicable_reason(self, root: Path) -> str:
        return "no Python dependency files (requirements*.txt or pyproject.toml)"

    @staticmethod
    def _declared(path: Path) -> list[str]:
        """Dependency lines as written. Files are only read: the project is never installed or built."""
        text = path.read_text(errors="replace")
        if path.name != "pyproject.toml":
            return [l.strip() for l in text.splitlines()
                    if l.strip() and not l.lstrip().startswith(("#", "-"))]
        import tomllib
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        proj = data.get("project") or {}
        deps = list(proj.get("dependencies") or [])
        for extra in (proj.get("optional-dependencies") or {}).values():
            deps += extra
        poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
        for name, spec in poetry.items():
            if name.lower() != "python":
                v = spec if isinstance(spec, str) else (spec.get("version", "") if isinstance(spec, dict) else "")
                deps.append(f"{name}=={v}" if re.fullmatch(r"\d[\w.]*", v or "") else f"{name}{v}")
        # self-references such as "code-reviewer[app]" are the project itself, not a library
        own = re.sub(r"[-_.]+", "-", str(proj.get("name", ""))).lower()
        return [d for d in deps if re.sub(r"[-_.]+", "-", re.split(r"[\[<>=~!; ]", d, maxsplit=1)[0]).lower() != own]

    @staticmethod
    def _locked(lock: Path) -> list[str]:
        import tomllib
        try:
            data = tomllib.loads(lock.read_text(errors="replace"))
        except tomllib.TOMLDecodeError:
            return []
        out = []
        for pkg in data.get("package", []):
            src = pkg.get("source") or {}
            if isinstance(src, dict) and (src.get("editable") or src.get("virtual") or src.get("directory")):
                continue  # the project itself
            if pkg.get("name") and pkg.get("version"):
                out.append(f"{pkg['name']}=={pkg['version']}")
        return out

    def scan(self, root: Path) -> ScannerResult:
        findings, notes, checked = [], [], 0
        for src in self._sources(root):
            lock = next((src.parent / l for l in self.LOCKS if (src.parent / l).exists()), None) \
                if src.name == "pyproject.toml" else None
            where = rel(root, lock or src)
            if lock:
                pinned = self._locked(lock)       # exact versions from the lock file: everything can be checked
            else:
                declared = self._declared(src)
                if not declared:
                    continue
                pinned = [d for d in declared if "==" in d]
                unpinned = [d for d in declared if "==" not in d]
                if unpinned:
                    findings.append(Finding(
                        rule_id="DEP-UNPINNED", severity=Severity.MED,
                        title=f"{len(unpinned)} Python dependencies are not pinned to an exact version",
                        file=rel(root, src), line=None, tool="pip-audit",
                        evidence=", ".join(unpinned[:6]) + (" ..." if len(unpinned) > 6 else ""),
                        why="A version range can't be checked against advisories (which version gets installed is "
                            "only decided at install time), and it changes silently between installs.",
                        fix="Commit a lock file (uv lock, poetry lock or pip-compile) so every install uses the same, "
                            "checked versions.", category="dependencies"))
            if not pinned:
                notes.append(f"{where}: no exact versions, so nothing could be checked")
                continue
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tmp:
                tmp.write("\n".join(pinned) + "\n")
            proc = run([*tool_cmd("pip-audit"), "-r", tmp.name, "--no-deps", "--disable-pip",
                        "-f", "json", "--progress-spinner", "off"], root)
            Path(tmp.name).unlink()
            if not proc.stdout.strip().startswith("{"):
                notes.append(f"{where}: {proc.stderr.strip().splitlines()[-1][:160] if proc.stderr.strip() else 'no output'}")
                continue
            checked += len(pinned)
            for dep in json.loads(proc.stdout).get("dependencies", []):
                vulns = {v["id"]: v for v in dep.get("vulns", [])}  # advisories can repeat
                if not vulns:
                    continue
                # The lowest version on the installed line that fixes every advisory (1.30.0, not 2.2.0, for
                # mcp 1.29.0): a major-version jump can break the project, as it would here.
                fixes = [", ".join(v.get("fix_versions", [])) for v in vulns.values()]
                ids = sorted(vulns)
                findings.append(Finding(
                    rule_id=f"DEP-VULN-{dep['name']}", severity=Severity.HIGH,
                    title=f"{dep['name']} {dep['version']} has {len(ids)} known vulnerabilit{'y' if len(ids) == 1 else 'ies'}",
                    file=where, line=None, tool="pip-audit",
                    evidence=f"{dep['name']}=={dep['version']}: {', '.join(ids)}",
                    why=_dep_why(ids[0], vulns[ids[0]].get("description") or ""),
                    fix=_fix_advice(dep['name'], dep['version'], fixes),
                    category="dependencies",
                    references=[f"https://osv.dev/vulnerability/{i}" for i in ids],
                ))
        failed = [n for n in notes if "nothing could be checked" not in n]
        status = Status.FAILED if failed else Status.RAN
        detail = f"{checked} exact version(s) checked" + (f"; {'; '.join(notes)}" if notes else "")
        return ScannerResult(self.name, self.covers, status, detail, findings)


class NpmAuditScanner(Scanner):
    name = "npm-audit"
    covers = "Known vulnerabilities in JavaScript/TypeScript dependencies"
    tool = "npm"
    tool_required = True  # a project with package-lock.json that has no npm is a coverage gap

    def applies(self, root: Path) -> bool:
        return any(p.name == "package-lock.json" for p in iter_files(root))

    def not_applicable_reason(self, root: Path) -> str:
        other = sorted({p.name for p in iter_files(root) if p.name in ("pnpm-lock.yaml", "yarn.lock", "bun.lockb")})
        if other:
            return f"the project uses {', '.join(other)}, which npm audit cannot read; Trivy checks it instead"
        return "not applicable to this project"

    def scan(self, root: Path) -> ScannerResult:
        findings = []
        for lock in (p for p in iter_files(root) if p.name == "package-lock.json"):
            proc = run([*tool_cmd("npm"), "audit", "--json", "--package-lock-only"], lock.parent)
            data = json.loads(proc.stdout or "{}")
            try:
                packages = json.loads(lock.read_text(encoding="utf-8")).get("packages", {})
            except (OSError, ValueError):
                packages = {}
            for name, v in data.get("vulnerabilities", {}).items():
                installed = sorted({str(packages.get(n, {}).get("version", "")) for n in v.get("nodes", [])} - {""})
                own = [x for x in v.get("via", []) if isinstance(x, dict)]
                through = sorted({x for x in v.get("via", []) if isinstance(x, str)})
                evidence = "; ".join(f"{x.get('title', 'advisory')} ({x.get('severity', '?')})" for x in own)[:400]
                if through:
                    evidence = (evidence + "; " if evidence else "") + f"vulnerable through {', '.join(through)}"
                findings.append(Finding(
                    rule_id=f"NPM-{name}", severity=Severity.parse(v.get("severity", "moderate")),
                    title=(f"{name} {', '.join(installed)}: known vulnerabilities (affected versions {v.get('range', '?')})"
                           if installed else f"{name} has known vulnerabilities (affected versions {v.get('range', '?')})"),
                    file=rel(root, lock), line=None, tool="npm-audit", evidence=evidence or name,
                    why=_dep_why("", "") + (f" {name}'s own code has no listed advisory: it is flagged because it "
                                            f"depends on {', '.join(through)}, which do{'es' if len(through) == 1 else ''}."
                                            if through and not own else ""),
                    fix=_npm_fix(name, v.get("fixAvailable")), category="dependencies",
                ))
        return ScannerResult(self.name, self.covers, Status.RAN, "", findings)


def _npm_fix(name: str, fix) -> str:
    """npm audit's own fix information: the exact upgrade, a plain 'npm audit fix', or that no fix exists."""
    if isinstance(fix, dict) and fix.get("name"):
        text = f"Upgrade {fix['name']} to {fix.get('version', 'the latest version')}"
        if fix["name"] != name:
            text += f" (it brings in a fixed {name})"
        if fix.get("isSemVerMajor"):
            text += "; this is a major version, so check its release notes for breaking changes"
        return text + "."
    if fix is True:
        return f"Run npm audit fix: a fixed version of {name} is available within the allowed version range."
    if fix is False:
        return f"No fixed version of {name} exists yet: remove it, replace it, or record why the vulnerable code path is not reachable."
    return DEP_FIX


_STRONG = re.compile(r"(?i)((?<![L])GPL|AGPL|SSPL|EUPL|OSL-|CC-BY-SA|Sleepycat)")
_WEAK = re.compile(r"(?i)(LGPL|MPL|EPL|CDDL|CPL-)")


_LINK_EXCEPTIONS = re.compile(r"(?i)WITH\s+(Classpath-exception|GCC-exception|LLVM-exception|Autoconf-exception)")
_RANK = {"none": 0, "weak": 1, "strong": 2}


def licence_level(expr: str) -> str:
    """'strong', 'weak' or 'none' for an SPDX expression. With OR the user picks one alternative, so the least
    restrictive counts; with AND every part applies, so the most restrictive counts. AND binds tighter than OR."""
    tokens = re.findall(r"\(|\)|[^\s()]+", expr)
    pos = 0

    def term() -> str:
        nonlocal pos
        if pos < len(tokens) and tokens[pos] == "(":
            pos += 1
            level = disjunction()
            pos += 1  # ")"
            return level
        words = []
        while pos < len(tokens) and tokens[pos] not in ("(", ")", "AND", "OR"):
            words.append(tokens[pos])
            pos += 1
        text = " ".join(words)
        if _STRONG.search(text):
            return "weak" if _LINK_EXCEPTIONS.search(text) else "strong"
        return "weak" if _WEAK.search(text) else "none"

    def conjunction() -> str:
        nonlocal pos
        level = term()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            level = max(level, term(), key=_RANK.get)
        return level

    def disjunction() -> str:
        nonlocal pos
        level = conjunction()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            level = min(level, conjunction(), key=_RANK.get)
        return level

    return disjunction() if tokens else "none"


def _vt(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.+-]", v.strip())[:4])


def _versions(entry: str) -> list[str]:
    """The real version numbers in one advisory's fix field. Trivy and OSV write "<0.0.0", "" or "*" when no fix
    exists; those are not versions and must never be shown as an upgrade target."""
    out = []
    for o in entry.split(","):
        o = re.sub(r"^\s*(>=|=|==|\^|~|v)\s*", "", o.strip())
        if re.match(r"\d", o):
            out.append(o)
    return out


def _fix_version(installed: str, fixed: list[str]) -> str:
    """The lowest version on the installed line that fixes every listed vulnerability that has a fix."""
    major = installed.split(".")[0]
    need = []
    for f in fixed:
        opts = _versions(f)
        same = [o for o in opts if o.split(".")[0] == major]
        if opts:
            need.append(min(same, key=_vt) if same else min(opts, key=_vt))
    return max(need, key=_vt) if need else "a fixed version"


_PLATFORM = re.compile(r"-(darwin|linux|linuxmusl|win32|windows|wasm32|freebsd|openbsd|netbsd|android|sunos|aix)"
                       r"(-(x64|arm64|arm|ia32|x86|ppc64|ppc64le|riscv64|s390x|mips64el|loong64|universal|gnu|musl|"
                       r"msvc|gnueabihf|eabi))*$")


def _package_family(name: str) -> str:
    """A package name without its platform suffix: @img/sharp-libvips-linux-x64 -> @img/sharp-libvips."""
    return _PLATFORM.sub("", name) or name


def _one_line(text: str, limit: int) -> str:
    """A tool's description as one plain line, cut at a word boundary."""
    text = re.sub(r"\s+", " ", text or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "…"


def _dep_why(worst_id: str, worst_description: str) -> str:
    """What a vulnerable library version means, for every library finding, with the worst advisory in its own words."""
    why = ("This version has publicly listed vulnerabilities. Attackers look for exactly these, and many have "
           "ready-made exploits, so the risk is real even where the code that uses the library looks fine.")
    desc = _one_line(worst_description, 300)
    return f"{why} The most serious ({worst_id}): {desc}" if desc and worst_id else why


def _fix_advice(pkg: str, installed: str, fixed: list[str]) -> str:
    """Upgrade advice that never claims more than it can: a vulnerability with no published fix is said so."""
    unfixed = sum(1 for f in fixed if not _versions(f))
    if unfixed == len(fixed):
        return (f"No fixed version of {pkg} exists for {'this vulnerability' if len(fixed) == 1 else 'these vulnerabilities'}: "
                "remove it or replace it with a maintained alternative.")
    target = _fix_version(installed, fixed)
    # Go pseudo-version (0.58.1-0.20261009181718-2f1f834330b2): the fix is in a commit that has no release yet.
    snapshot = (" That version is a development snapshot (a commit), not a release: use the first tagged release "
                "after it, normally the latest.") if re.search(r"\d{14}-[0-9a-f]{12}$", target) else ""
    if unfixed:
        return (f"Upgrade {pkg} to {target} or later (clears {len(fixed) - unfixed} of the {len(fixed)} listed); "
                f"the other {unfixed} have no fix yet, so plan to replace {pkg} or record why they cannot be "
                f"reached.{snapshot}")
    return f"Upgrade {pkg} to {target} or later (clears all of the vulnerabilities listed).{snapshot}"


TRIVY_DB_MAX_AGE_DAYS = 7
_TRIVY_LOCK = threading.Lock()


def _trivy_cache() -> Path:
    """A database folder Trivy may update. The image ships one in /opt/trivy-cache, owned by root so that it can't be
    tampered with; the app runs as an ordinary user, so Trivy's own update failed there ("permission denied") once
    the shipped copy was a day old. A writable copy is made on first use and kept up to date by Trivy itself."""
    shipped = Path(os.environ.get("TRIVY_CACHE_DIR", "") or Path.home() / ".cache" / "trivy")
    if os.access(shipped, os.W_OK) or not shipped.exists():
        return shipped
    own = Path(os.environ.get("CODE_REVIEWER_TRIVY_CACHE", "") or Path(tempfile.gettempdir()) / "code-reviewer-trivy")
    if not (own / "db" / "trivy.db").exists() and (shipped / "db").is_dir():
        shutil.copytree(shipped / "db", own / "db", dirs_exist_ok=True)
    own.mkdir(parents=True, exist_ok=True)
    return own


def _db_download_failed(stderr: str) -> bool:
    return bool(re.search(r"(?i)(download|update).{0,40}(vulnerability )?DB|DB.{0,40}(download|update)", stderr))


def _db_age_days(cache: Path) -> int | None:
    try:
        meta = json.loads((cache / "db" / "metadata.json").read_text())
        updated = datetime.fromisoformat(meta["UpdatedAt"].replace("Z", "+00:00"))
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return max(0, (datetime.now(timezone.utc) - updated).days)


class TrivyScanner(Scanner):
    name = "trivy"
    covers = "Dependency vulnerabilities in all languages, Dockerfile/compose/IaC misconfiguration, licences"
    tool = "trivy"

    def scan(self, root: Path) -> ScannerResult:
        cache = _trivy_cache()
        base = [*tool_cmd("trivy"), "fs", "--quiet", "--format", "json", "--cache-dir", str(cache),
                "--scanners", "vuln,misconfig,license", "--skip-dirs", "node_modules,.venv"]
        db_note = ""
        with _TRIVY_LOCK:   # one database update at a time (the consistency check and other jobs run alongside)
            proc = run([*base, "."], root)
            if proc.returncode != 0 and _db_download_failed(proc.stderr) and (cache / "db" / "trivy.db").exists():
                # No internet, or the update service is down: use the database already here, say how old it is,
                # and refuse to vouch for anything when it is too old to be trusted.
                age = _db_age_days(cache)
                if age is None or age > TRIVY_DB_MAX_AGE_DAYS:
                    raise RuntimeError(
                        f"the vulnerability database could not be updated and the copy here is "
                        f"{'of unknown age' if age is None else f'{age} days old'} (limit {TRIVY_DB_MAX_AGE_DAYS}), "
                        "so library vulnerabilities were not checked. Allow the server to reach mirror.gcr.io "
                        "or rebuild the image with --no-cache.")
                proc = run([*base, "--skip-db-update", "."], root)
                db_note = (f"vulnerability database could not be updated; used the copy here, {age} day(s) old, "
                           "so advisories published since then are not included")
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip()[-300:])
        findings = []
        for res in json.loads(proc.stdout).get("Results", []):
            target = res.get("Target", "")
            # One finding per package version, listing every vulnerability in it. A lock file often holds the same
            # package at the same version several times; that is one upgrade, not several problems.
            groups: dict[tuple[str, str], dict[str, dict]] = {}
            for v in res.get("Vulnerabilities") or []:
                groups.setdefault((v["PkgName"], v.get("InstalledVersion", "")), {}).setdefault(v["VulnerabilityID"], v)
            for (pkg, ver), vulns in groups.items():
                items = sorted(vulns.values(), key=lambda v: -Severity.parse(v.get("Severity", "MEDIUM")))
                worst = Severity.parse(items[0].get("Severity", "MEDIUM"))
                title = (f"{pkg} {ver}: {items[0].get('Title', items[0]['VulnerabilityID'])}" if len(items) == 1 else
                         f"{pkg} {ver}: {len(items)} known vulnerabilities, worst: {items[0].get('Title', items[0]['VulnerabilityID'])}")
                findings.append(Finding(
                    rule_id=f"DEP-{pkg}@{ver}", severity=worst, title=title, file=target, line=None, tool="trivy",
                    evidence="; ".join(f"{v['VulnerabilityID']} ({v.get('Severity', '?')}): {v.get('Title', '')}"[:160]
                                       for v in items),
                    why=_dep_why(items[0].get("VulnerabilityID", ""), items[0].get("Description", "")),
                    fix=_fix_advice(pkg, ver, [v.get("FixedVersion") or "" for v in items]),
                    category="dependencies", references=[v.get("PrimaryURL", "") for v in items][:5],
                ))
            for m in res.get("Misconfigurations") or []:
                if m.get("Status") == "PASS":
                    continue
                sev = Severity.parse(m.get("Severity", "MEDIUM"))
                if m["ID"] in TRIVY_HYGIENE_ONLY:
                    sev = Severity.LOW  # image size and tidiness, not security
                findings.append(Finding(
                    rule_id=f"TRIVY-{m['ID']}", severity=sev,
                    title=m.get("Title", m["ID"]), file=target,
                    line=(m.get("CauseMetadata") or {}).get("StartLine"), tool="trivy",
                    evidence=m.get("Message", ""), why=_one_line(m.get("Description", ""), 400),
                    fix=m.get("Resolution", ""), category="configuration",
                ))
            # One finding per library: the platform builds of one package (@img/sharp-libvips-linux-x64,
            # -darwin-arm64, ...) are one licence decision, not one per operating system.
            families: dict[tuple[str, str], list[dict]] = {}
            for lic in res.get("Licenses") or []:
                if lic.get("Severity") not in ("HIGH", "CRITICAL"):
                    continue
                level = licence_level(lic.get("Name", ""))
                if level in ("strong", "weak"):
                    families.setdefault((level, _package_family(lic.get("PkgName", ""))), []).append(lic)
            for (level, family), lics in families.items():
                names = sorted({lic.get("Name", "") for lic in lics})
                pkgs = sorted({lic.get("PkgName", "") for lic in lics})
                who = pkgs[0] if len(pkgs) == 1 else f"{family} ({len(pkgs)} platform builds)"
                evidence = "; ".join(names) + ("" if len(pkgs) == 1 else f": {', '.join(pkgs)}")
                if level == "strong":
                    findings.append(Finding(
                        rule_id="LICENSE-RESTRICTED", severity=Severity.HIGH,
                        title=f"{who} uses a restrictive licence ({'; '.join(names)})",
                        file=target, line=None, tool="trivy", evidence=evidence,
                        why="Strong copyleft licences (GPL, AGPL, SSPL) can oblige TForge to publish its own code "
                            "when the library is shipped with it or, for AGPL, offered over a network.",
                        fix="Replace the package or get a legal sign-off.", category="licensing",
                    ))
                else:
                    findings.append(Finding(
                        rule_id="LICENSE-WEAK-COPYLEFT", severity=Severity.LOW,
                        title=f"{who} uses a weak copyleft licence ({'; '.join(names)})",
                        file=target, line=None, tool="trivy", evidence=evidence,
                        why="Weak copyleft (LGPL, MPL, EPL) applies to the library itself, not to TForge code that "
                            "uses it as a separate, replaceable library. Changes to the library, or linking it "
                            "statically into a binary, bring duties that need a legal check.",
                        fix="Record it in the licence register; keep the library unmodified and replaceable, or "
                            "get a legal sign-off.", category="licensing",
                    ))
        return ScannerResult(self.name, self.covers, Status.RAN, db_note, findings)
