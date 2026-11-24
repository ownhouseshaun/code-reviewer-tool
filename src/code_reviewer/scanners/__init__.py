from .dataflows import DataFlowScanner
from .deps import NpmAuditScanner, PipAuditScanner, TrivyScanner
from .hygiene import HygieneScanner
from .secrets import SecretsScanner
from .static import BanditScanner, SemgrepScanner


def default_scanners(extra_semgrep: list[str] | None = None):
    return [
        SecretsScanner(),
        SemgrepScanner(extra_semgrep),
        BanditScanner(),
        PipAuditScanner(),
        NpmAuditScanner(),
        TrivyScanner(),
        HygieneScanner(),
        DataFlowScanner(),
    ]
