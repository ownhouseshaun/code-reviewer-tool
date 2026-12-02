from .agent_tools import AgentToolsScanner
from .dataflows import DataFlowScanner
from .deps import NpmAuditScanner, PipAuditScanner, TrivyScanner
from .hygiene import HygieneScanner
from .routes import RoutesScanner
from .secrets import SecretsScanner
from .strengths import StrengthsScanner
from .static import BanditScanner, SemgrepScanner


def default_scanners(extra_semgrep: list[str] | None = None, profile=None):
    return [
        SecretsScanner(),
        SemgrepScanner(extra_semgrep, profile.sensitive_routes if profile and profile.present else None),
        BanditScanner(),
        PipAuditScanner(),
        NpmAuditScanner(),
        TrivyScanner(),
        HygieneScanner(),
        DataFlowScanner(profile),
        StrengthsScanner(),
        RoutesScanner(profile.sensitive_routes if profile and profile.present else None,
                      profile.staff_only_routes if profile and profile.present else None),
        AgentToolsScanner(),
    ]
