"""Known vulnerabilities in third-party libraries, and container/IaC checks via Trivy."""

from __future__ import annotations

import json
import re
import tempfile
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

    def _req_files(self, root: Path) -> list[Path]:
        return [p for p in iter_files(root) if re.fullmatch(r"requirements.*\.txt", p.name)]

    def applies(self, root: Path) -> bool:
        return bool(self._req_files(root))

    def scan(self, root: Path) -> ScannerResult:
        findings, notes = [], []
        for req in self._req_files(root):
            text = req.read_text(errors="replace")
            unpinned = [l for l in text.splitlines()
                        if l.strip() and not l.lstrip().startswith(("#", "-")) and "==" not in l]
            if unpinned:
                findings.append(Finding(
                    rule_id="DEP-UNPINNED", severity=Severity.MED,
                    title=f"{len(unpinned)} dependencies are not pinned to an exact version",
                    file=rel(root, req), line=None, tool="pip-audit",
                    evidence=", ".join(l.strip() for l in unpinned[:6]),
                    why="Unpinned versions can't be checked against advisories and change silently between installs.",
                    fix="Pin exact versions (pip-compile or uv lock) and commit the lock file.",
                    category="dependencies",
                ))
            pinned = [l for l in text.splitlines() if "==" in l and not l.lstrip().startswith("#")]
            if not pinned:
                notes.append(f"{rel(root, req)}: nothing pinned, so nothing could be checked")
                continue
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tmp:
                tmp.write("\n".join(pinned) + "\n")
            proc = run([*tool_cmd("pip-audit"), "-r", tmp.name, "--no-deps", "--disable-pip",
                        "-f", "json", "--progress-spinner", "off"], root)
            Path(tmp.name).unlink()
            if not proc.stdout.strip().startswith("{"):
                notes.append(f"{rel(root, req)}: {proc.stderr.strip().splitlines()[-1][:160] if proc.stderr.strip() else 'no output'}")
                continue
            for dep in json.loads(proc.stdout).get("dependencies", []):
                vulns = {v["id"]: v for v in dep.get("vulns", [])}  # advisories can repeat
                if not vulns:
                    continue
                fixes = sorted({fv for v in vulns.values() for fv in v.get("fix_versions", [])},
                               key=lambda s: [int(x) if x.isdigit() else 0 for x in s.split(".")])
                ids = sorted(vulns)
                findings.append(Finding(
                    rule_id=f"DEP-VULN-{dep['name']}", severity=Severity.HIGH,
                    title=f"{dep['name']} {dep['version']} has {len(ids)} known vulnerabilit{'y' if len(ids) == 1 else 'ies'}",
                    file=rel(root, req), line=None, tool="pip-audit",
                    evidence=f"{dep['name']}=={dep['version']}: {', '.join(ids)}",
                    why=(next(iter(vulns.values())).get("description") or "")[:400],
                    fix=f"Upgrade to {fixes[-1] if fixes else 'a fixed version (none published yet)'} or later. {DEP_FIX}",
                    category="dependencies",
                    references=[f"https://osv.dev/vulnerability/{i}" for i in ids],
                ))
        failed = [n for n in notes if "nothing pinned" not in n]
        status = Status.FAILED if failed else Status.RAN
        return ScannerResult(self.name, self.covers, status, "; ".join(notes), findings)


class NpmAuditScanner(Scanner):
    name = "npm-audit"
    covers = "Known vulnerabilities in JavaScript/TypeScript dependencies"
    tool = "npm"

    def applies(self, root: Path) -> bool:
        return any(p.name == "package-lock.json" for p in iter_files(root))

    def scan(self, root: Path) -> ScannerResult:
        findings = []
        for lock in (p for p in iter_files(root) if p.name == "package-lock.json"):
            proc = run([*tool_cmd("npm"), "audit", "--json", "--package-lock-only"], lock.parent)
            data = json.loads(proc.stdout or "{}")
            for name, v in data.get("vulnerabilities", {}).items():
                findings.append(Finding(
                    rule_id=f"NPM-{name}", severity=Severity.parse(v.get("severity", "moderate")),
                    title=f"{name} has known vulnerabilities ({v.get('range', '')})",
                    file=rel(root, lock), line=None, tool="npm-audit", evidence=name,
                    fix=DEP_FIX, category="dependencies",
                ))
        return ScannerResult(self.name, self.covers, Status.RAN, "", findings)


class TrivyScanner(Scanner):
    name = "trivy"
    covers = "Dependency vulnerabilities in all languages, Dockerfile/compose/IaC misconfiguration, licences"
    tool = "trivy"

    def scan(self, root: Path) -> ScannerResult:
        proc = run([*tool_cmd("trivy"), "fs", "--quiet", "--format", "json",
                    "--scanners", "vuln,misconfig,license", "--skip-dirs", "node_modules,.venv", "."], root)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip()[-300:])
        findings = []
        for res in json.loads(proc.stdout).get("Results", []):
            target = res.get("Target", "")
            for v in res.get("Vulnerabilities") or []:
                findings.append(Finding(
                    rule_id=v["VulnerabilityID"], severity=Severity.parse(v.get("Severity", "MEDIUM")),
                    title=f"{v['PkgName']} {v.get('InstalledVersion', '')}: {v.get('Title', v['VulnerabilityID'])}",
                    file=target, line=None, tool="trivy", evidence=v["PkgName"],
                    fix=f"Upgrade to {v.get('FixedVersion') or 'a fixed version'}.",
                    category="dependencies", references=[v.get("PrimaryURL", "")],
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
                    evidence=m.get("Message", ""), fix=m.get("Resolution", ""), category="configuration",
                ))
            for lic in res.get("Licenses") or []:
                if lic.get("Severity") in ("HIGH", "CRITICAL"):
                    findings.append(Finding(
                        rule_id="LICENSE-RESTRICTED", severity=Severity.HIGH,
                        title=f"{lic.get('PkgName')} uses a restrictive licence ({lic.get('Name')})",
                        file=target, line=None, tool="trivy", evidence=lic.get("Name", ""),
                        why="Copyleft licences such as AGPL/GPL can oblige TForge to publish its own code.",
                        fix="Replace the package or get a legal sign-off.", category="licensing",
                    ))
        return ScannerResult(self.name, self.covers, Status.RAN, "", findings)
