"""How a project's profile changes the review.

The scanners find the same things in every project. This module applies what the profile says about *this*
project: who can reach it, what data it holds, where its users are, whether it uses AI, and how strict the
gate is. Every change it makes is recorded and shown in both reports under "How the profile shaped this
review", so nothing the profile does is hidden.
"""

from __future__ import annotations

from .models import Finding, ScannerResult, Severity

# Weaknesses that an outsider can reach directly when the app is on the internet.
EXPOSED_CATEGORIES = ("injection", "authentication", "authorization", "transport", "configuration", "cryptography")
# Findings about personal information and where it goes.
DATA_CATEGORIES = ("privacy", "data-egress", "ai-provider")
# Good practices that stop being optional once the internet can reach the app (strengths.py area names).
REQUIRED_WHEN_PUBLIC = {"Security headers": "security headers (CSP, HSTS, frame protection)",
                        "Rate limiting": "rate limiting on login and other abusable routes"}


def _raise(f: Finding, to: Severity, why: str) -> bool:
    """Raise a finding's severity (never lower it). Returns True if it changed."""
    if f.severity >= to or f.category == "ai-suggestion":
        return False
    f.severity = to
    f.why = (f.why + " " if f.why else "") + f"Raised because {why}."
    return True


def gate_for(prof) -> Severity:
    """The severity at which the review fails. Strict (fail at MED) unless the owner deliberately chose standard
    for an existing project: the review decides whether code is safe, so when in doubt it is strict."""
    if prof.present and prof.stage != "new" and prof.strictness == "standard":
        return Severity.HIGH
    return Severity.MED


def apply(results: list[ScannerResult], prof) -> list[str]:
    """Adjust findings for this project and add the findings only its profile makes relevant."""
    if not prof.present:
        return []
    applied: list[str] = []
    if prof.description:
        applied.append(f"What it does (from the owner): {prof.description[:300]}")
    if prof.notes:
        applied.append(f"Notes for reviewers (from the owner): {prof.notes[:500]}")
    findings = [f for r in results for f in r.findings]

    # 1. Internet-facing projects: weaknesses an outsider can reach are one level more serious.
    if prof.internet_facing:
        n = sum(_raise(f, Severity.HIGH, "the project can be reached from the internet")
                for f in findings if f.category in EXPOSED_CATEGORIES and f.severity == Severity.MED)
        applied.append(f"Internet-facing (exposure or users): {n} weakness(es) an outsider can reach raised from "
                       "MED to HIGH" if n else "Internet-facing: no medium-level weaknesses needed raising")
        strengths = next((r for r in results if r.name == "strengths"), None)
        missing = [m for m in (strengths.improvements if strengths else []) if m["area"] in REQUIRED_WHEN_PUBLIC]
        for m in missing:
            target = next((r for r in results if r.name == "project-profile"), None) or results[-1]
            target.findings.append(Finding(
                f"PROFILE-PUBLIC-NO-{m['area'].upper().replace(' ', '-')}", Severity.HIGH,
                f"Internet-facing project without {REQUIRED_WHEN_PUBLIC[m['area']]}", ".", None, "built-in",
                why="The profile says this project can be reached from the internet, where this protection is a "
                    "baseline requirement rather than a nice-to-have.",
                fix=m["detail"], category="configuration", regulations=["POPIA-19", "ISO27001-A.8.9"]))
        if missing:
            applied.append("Internet-facing: required protections checked; missing: "
                           + ", ".join(m["area"].lower() for m in missing))

    # 2. Higher-risk personal information: privacy findings are one level more serious.
    sensitive = prof.sensitive_data
    if sensitive:
        n = sum(_raise(f, Severity.HIGH, "the project holds " + ", ".join(sensitive))
                for f in findings if f.category in DATA_CATEGORIES and f.severity == Severity.MED)
        applied.append(f"Holds {', '.join(sensitive)}: {n} privacy or data-sharing finding(s) raised from MED to HIGH"
                       if n else f"Holds {', '.join(sensitive)}: no medium-level privacy findings needed raising")

    # 2b. A route anyone on the internet can call, in a project that holds personal information: the data is open.
    if prof.internet_facing and sensitive:
        n = sum(_raise(f, Severity.BLOCKER, "anyone on the internet can call this route and the project holds "
                       + ", ".join(sensitive)) for f in findings if f.rule_id == "ROUTE-NO-LOGIN")
        if n:
            applied.append(f"Internet-facing with {', '.join(sensitive)}: {n} route(s) with no login check raised to "
                           "BLOCKER")

    # 3. Card payments: a card number anywhere in the code is a PCI DSS breach in itself.
    if prof.data.get("card_payments"):
        n = sum(_raise(f, Severity.BLOCKER, "the project takes card payments (PCI DSS)")
                for f in findings if f.rule_id == "PII-CARD-NUMBER")
        applied.append(f"Card payments: card numbers in files are BLOCKERs (PCI DSS); {n} found")
        for f in findings:
            if f.category in ("privacy", "secrets"):
                f.regulations = _with(f, "PCI-3")

    # 4. EU users: GDPR applies alongside POPIA.
    if any(r.upper() in ("EU", "EEA") for r in prof.regions):
        n = 0
        for f in findings:
            if f.category in ("privacy", "secrets"):
                f.regulations = _with(f, "GDPR-32"); n += 1
            elif f.category in ("data-egress", "ai-provider"):
                f.regulations = _with(f, "GDPR-44"); n += 1
        applied.append(f"EU users: GDPR Art 32 (security) and Art 44 (transfers) added to {n} finding(s)")

    # 5. The profile says the project does not use AI, but the code talks to an AI provider.
    flows = next((r for r in results if r.name == "data-flows"), None)
    ai_found = [d for d in (flows.inventory if flows else []) if d["kind"] == "AI provider"]
    if not prof.ai.get("uses_ai", True) and ai_found:
        target = next((r for r in results if r.name == "project-profile"), None) or results[-1]
        target.findings.append(Finding(
            "PROFILE-AI-UNDECLARED", Severity.HIGH,
            "The profile says the project does not use AI, but the code sends data to: "
            + ", ".join(d["service"] for d in ai_found), ai_found[0]["files"][0], None, "built-in",
            evidence="; ".join(", ".join(d["evidence"][:2]) for d in ai_found)[:300],
            why="Undeclared AI use means no AI risk assessment, no supplier contract and no transfer basis "
                "(ISO 42001 A.5, POPIA s21 and s72).",
            fix="Correct the profile (the project uses AI) and record the providers, or remove the AI calls.",
            category="ai-provider", regulations=["POPIA-21", "POPIA-72", "ISO42001-A.10.3"]))
        applied.append("Profile says no AI: checked the code for AI providers; found "
                       + ", ".join(d["service"] for d in ai_found))
    elif not prof.ai.get("uses_ai", True):
        applied.append("Profile says no AI: checked, and the code talks to no AI provider")

    # 6. Approved providers, models and services (checked in data-flows) and sensitive routes (Semgrep).
    for label, value in (("AI providers", prof.approved_providers), ("AI models", prof.approved_models),
                         ("outside services", prof.approved_services)):
        if value is not None:
            applied.append(f"Approved {label}: {', '.join(value)}; anything else in the code is flagged")
    if prof.sensitive_routes:
        applied.append("Extra sensitive routes must require login: " + ", ".join(prof.sensitive_routes))
    if prof.staff_only_routes:
        applied.append("Staff-only routes must check the role: " + ", ".join(prof.staff_only_routes))
    if prof.skip_paths:
        applied.append("Folders left out of the review: " + ", ".join(prof.skip_paths))
    applied.append("Test code: " + ("issues only in tests are noted at LOW (relaxed)" if prof.test_code == "relaxed"
                                    else "issues in tests keep their full severity (strict)"))
    applied.append("Gate: " + ("fails at MED and above (" + ("new project" if prof.stage == "new" else "strict") + ")"
                               if gate_for(prof) == Severity.MED else
                               "fails at HIGH and above (standard: chosen by the owner instead of the strict default)"))
    return applied


def _with(f: Finding, code: str) -> list[str]:
    from .regulations import clauses_for
    regs = list(f.regulations or clauses_for(f))
    return regs if code in regs else regs + [code]
