"""Shared data types: findings, scanner results and the overall review."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered so that a bigger number is worse. Matches the manager's review labels."""

    LOW = 1
    MED = 2
    HIGH = 3
    BLOCKER = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        aliases = {
            "INFO": "LOW", "NOTE": "LOW", "LOW": "LOW",
            "MEDIUM": "MED", "MODERATE": "MED", "MED": "MED", "WARNING": "MED",
            "HIGH": "HIGH", "ERROR": "HIGH",
            "CRITICAL": "BLOCKER", "BLOCKER": "BLOCKER",
            # A published vulnerability whose severity has not been rated yet (Trivy "UNKNOWN", common for Go
            # advisories) cannot be shown to be minor, so it counts as HIGH, never as low or as no finding.
            "UNKNOWN": "HIGH", "UNRATED": "HIGH", "NONE": "HIGH",
        }
        key = aliases.get(value.strip().upper())
        if key is None:
            raise ValueError(f"unknown severity: {value!r}")
        return cls[key]


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    file: str
    line: int | None
    tool: str
    evidence: str = ""
    why: str = ""
    fix: str = ""
    category: str = "security"
    references: list[str] = field(default_factory=list)
    regulations: list[str] = field(default_factory=list)
    ai_note: dict | None = None  # Claude's verdict; advisory only, never changes the gate
    context: str = ""            # numbered source lines around the finding, secrets redacted

    @property
    def fingerprint(self) -> str:
        """Stable ID used by the baseline. Ignores line numbers so edits above a finding don't change it."""
        raw = f"{self.rule_id}|{self.file}|{self.evidence.strip()[:200]}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["fingerprint"] = self.fingerprint
        return d


class Status:
    RAN = "RAN"
    NOT_RUN = "NOT RUN"          # tool missing or not applicable
    FAILED = "FAILED"            # tool crashed: the review cannot pass
    NOT_CHECKED = "NOT CHECKED"  # a policy the check depends on was not supplied


@dataclass
class ScannerResult:
    name: str
    covers: str
    status: str
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)
    inventory: list[dict] = field(default_factory=list)
    strengths: list[dict] = field(default_factory=list)      # what the project does well
    improvements: list[dict] = field(default_factory=list)   # worth doing even when the review passes
    coverage: list[str] = field(default_factory=list)        # limits of what this check could analyse (not findings)
    routes: list[dict] = field(default_factory=list)         # every route and how it is protected


@dataclass
class Review:
    target: str
    commit: str
    started: str
    results: list[ScannerResult]
    accepted: list[tuple[Finding, dict]] = field(default_factory=list)
    profile_effects: list[str] = field(default_factory=list)   # how the project profile changed this review
    source: str = ""                                            # the code reviewed: zip name, repository or folder
    coverage: dict = field(default_factory=dict)                # languages found and what analysed them

    @property
    def findings(self) -> list[Finding]:
        out = [f for r in self.results for f in r.findings]
        return sorted(out, key=lambda f: (-f.severity, f.file, f.line or 0))
