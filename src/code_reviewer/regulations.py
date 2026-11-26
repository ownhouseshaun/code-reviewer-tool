"""Regulation and standard clauses the findings map to, and the organisational checks code can never prove.

Clause numbers and titles were checked against the source texts: POPIA (Act 4 of 2013, Government Gazette
37067); EU AI Act (EUR-Lex consolidated text of 27 Jul 2026); ISO/IEC 42001:2023 (first edition);
ISO/IEC 27001:2022 (third edition); ISO 9001:2015 (fifth edition). Only clause numbers and short titles
are used here: the ISO texts are copyright and are not stored in this repository.
"""

from __future__ import annotations

from .models import Finding

CLAUSES: dict[str, tuple[str, str]] = {
    # POPIA
    "POPIA-10": ("POPIA s10", "Minimality"),
    "POPIA-14": ("POPIA s14", "Retention and restriction of records"),
    "POPIA-19": ("POPIA s19", "Security measures on integrity and confidentiality of personal information"),
    "POPIA-20": ("POPIA s20", "Information processed by operator or person acting under authority"),
    "POPIA-21": ("POPIA s21", "Security measures regarding information processed by operator"),
    "POPIA-22": ("POPIA s22", "Notification of security compromises"),
    "POPIA-72": ("POPIA s72", "Transfers of personal information outside Republic"),
    # EU AI Act
    "EUAI-12": ("EU AI Act Art 12", "Record-keeping"),
    "EUAI-15": ("EU AI Act Art 15", "Accuracy, robustness and cybersecurity"),
    "EUAI-50": ("EU AI Act Art 50", "Transparency obligations for providers and deployers of certain AI systems"),
    # ISO/IEC 42001:2023 Annex A
    "ISO42001-A.6.2.6": ("ISO/IEC 42001 A.6.2.6", "AI system operation and monitoring"),
    "ISO42001-A.6.2.8": ("ISO/IEC 42001 A.6.2.8", "AI system recording of event logs"),
    "ISO42001-A.7.5": ("ISO/IEC 42001 A.7.5", "Data provenance"),
    "ISO42001-A.10.3": ("ISO/IEC 42001 A.10.3", "Suppliers"),
    # ISO/IEC 27001:2022 Annex A
    "ISO27001-A.5.17": ("ISO/IEC 27001 A.5.17", "Authentication information"),
    "ISO27001-A.5.19": ("ISO/IEC 27001 A.5.19", "Information security in supplier relationships"),
    "ISO27001-A.5.23": ("ISO/IEC 27001 A.5.23", "Information security for use of cloud services"),
    "ISO27001-A.5.34": ("ISO/IEC 27001 A.5.34", "Privacy and protection of personal identifiable information (PII)"),
    "ISO27001-A.8.3": ("ISO/IEC 27001 A.8.3", "Information access restriction"),
    "ISO27001-A.8.5": ("ISO/IEC 27001 A.8.5", "Secure authentication"),
    "ISO27001-A.8.8": ("ISO/IEC 27001 A.8.8", "Management of technical vulnerabilities"),
    "ISO27001-A.8.9": ("ISO/IEC 27001 A.8.9", "Configuration management"),
    "ISO27001-A.8.11": ("ISO/IEC 27001 A.8.11", "Data masking"),
    "ISO27001-A.8.12": ("ISO/IEC 27001 A.8.12", "Data leakage prevention"),
    "ISO27001-A.8.15": ("ISO/IEC 27001 A.8.15", "Logging"),
    "ISO27001-A.8.24": ("ISO/IEC 27001 A.8.24", "Use of cryptography"),
    "ISO27001-A.8.28": ("ISO/IEC 27001 A.8.28", "Secure coding"),
    "ISO27001-A.8.29": ("ISO/IEC 27001 A.8.29", "Security testing in development and acceptance"),
    "ISO27001-A.8.33": ("ISO/IEC 27001 A.8.33", "Test information"),
    # ISO 9001:2015
    "ISO9001-8.3.4": ("ISO 9001 8.3.4", "Design and development controls"),
    "ISO9001-10.2": ("ISO 9001 10.2", "Nonconformity and corrective action"),
    # Switched on by the project profile: EU users (GDPR) and card payments (PCI DSS)
    "GDPR-32": ("GDPR Art 32", "Security of processing"),
    "GDPR-44": ("GDPR Art 44", "General principle for transfers"),
    "PCI-3": ("PCI DSS v4.0 Req 3", "Protect stored account data"),
}

# Findings without explicit clauses map by category.
BY_CATEGORY = {
    "secrets": ["POPIA-19", "EUAI-15", "ISO27001-A.5.17", "ISO27001-A.8.28"],
    "injection": ["POPIA-19", "EUAI-15", "ISO27001-A.8.28"],
    "authentication": ["POPIA-19", "EUAI-15", "ISO27001-A.8.5"],
    "authorization": ["POPIA-19", "EUAI-15", "ISO27001-A.8.3"],
    "cryptography": ["POPIA-19", "EUAI-15", "ISO27001-A.8.24"],
    "transport": ["POPIA-19", "EUAI-15", "ISO27001-A.8.24"],
    "configuration": ["POPIA-19", "ISO27001-A.8.9"],
    "dependencies": ["POPIA-19", "EUAI-15", "ISO27001-A.8.8"],
    "privacy": ["POPIA-19", "ISO27001-A.5.34", "ISO27001-A.8.11"],
    "data-egress": ["POPIA-20", "POPIA-21", "POPIA-72", "ISO27001-A.5.19", "ISO27001-A.8.12"],
    "ai-provider": ["POPIA-21", "POPIA-72", "ISO42001-A.10.3", "ISO27001-A.5.19"],
    "ai-risk": ["EUAI-15", "ISO42001-A.6.2.6", "ISO27001-A.8.28"],
    "quality": ["ISO27001-A.8.29", "ISO9001-8.3.4"],
    "reliability": ["ISO27001-A.8.15"],
    "security": ["ISO27001-A.8.28"],
    "licensing": [],
}

# Things a code scan can never establish. Listed on every report so nobody mistakes a PASS for compliance.
ORGANISATIONAL = [
    ("POPIA s55", "An Information Officer is registered with the Information Regulator."),
    ("POPIA s21 / ISO 27001 A.5.20", "A written contract with security terms exists for every service in 'Where data goes'."),
    ("POPIA s72", "Each service outside South Africa has a documented transfer basis."),
    ("POPIA s22 / ISO 27001 A.5.24", "A security-incident and breach-notification procedure exists and has an owner."),
    ("POPIA s14 / ISO 27001 A.8.10", "Retention and deletion periods are defined for each kind of personal information, including logs and backups."),
    ("EU AI Act Art 6/Annex III", "Each AI feature has been classified for risk; the result is recorded."),
    ("EU AI Act Art 50 / ISO 42001 A.8.2", "Users are told when they are dealing with an AI system or AI-generated content."),
    ("ISO 42001 A.5.2", "An AI system impact assessment has been done for each AI feature."),
    ("ISO 42001 A.2.2", "An approved AI policy exists (TForge's is being written)."),
    ("ISO 42001 A.6.2.8", "AI calls are logged: model, provider, time, user, outcome, kept for a defined period."),
    ("ISO 27001 A.8.4", "Access to the source code repository is restricted and reviewed."),
    ("ISO 27001 A.8.32 / ISO 9001 8.5.6", "Changes go through a controlled process (review, approval, record) before release."),
    ("ISO 27001 A.8.31", "Development, test and production are separate, and production data is not used in testing."),
    ("ISO 9001 10.2", "Each finding has a recorded corrective action, owner and due date, and is checked once fixed."),
    ("ISO 27001 A.8.29", "An independent penetration test has been done before go-live (planned once paid tools are approved)."),
]


def clauses_for(f: Finding) -> list[str]:
    regs = list(f.regulations or BY_CATEGORY.get(f.category, []))
    if f.category in ("authorization", "privacy", "data-egress", "ai-provider") and "ISO27001-A.8.28" not in regs:
        regs.append("ISO27001-A.8.28")  # these are also secure-coding matters
    return regs
