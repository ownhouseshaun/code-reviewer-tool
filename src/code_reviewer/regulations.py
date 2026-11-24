"""Regulation clauses the findings map to, and the organisational checks code can never prove.

Titles were checked against the documents in policies/ (POPIA Act 4 of 2013; EU AI Act consolidated text
of 27 Jul 2026; NIST AI RMF to ISO/IEC 42001 crosswalk). ISO controls are cited as numbered in that
crosswalk, which used the FDIS draft: confirm against the official standard once it is purchased.
"""

from __future__ import annotations

from .models import Finding

CLAUSES: dict[str, tuple[str, str]] = {
    "POPIA-10": ("POPIA s10", "Minimality"),
    "POPIA-14": ("POPIA s14", "Retention and restriction of records"),
    "POPIA-19": ("POPIA s19", "Security measures on integrity and confidentiality of personal information"),
    "POPIA-20": ("POPIA s20", "Information processed by operator or person acting under authority"),
    "POPIA-21": ("POPIA s21", "Security measures regarding information processed by operator"),
    "POPIA-22": ("POPIA s22", "Notification of security compromises"),
    "POPIA-72": ("POPIA s72", "Transfers of personal information outside Republic"),
    "EUAI-12": ("EU AI Act Art 12", "Record-keeping"),
    "EUAI-15": ("EU AI Act Art 15", "Accuracy, robustness and cybersecurity"),
    "EUAI-50": ("EU AI Act Art 50", "Transparency obligations for providers and deployers of certain AI systems"),
    "ISO-B.6.2.6": ("ISO/IEC 42001 B.6.2.6*", "AI system operation and monitoring"),
    "ISO-B.6.2.8": ("ISO/IEC 42001 B.6.2.8*", "AI system recording of event logs"),
    "ISO-B.10.3": ("ISO/IEC 42001 B.10.3*", "Suppliers"),
}

# Findings without explicit clauses still map by category: a security hole is a POPIA s19 and an
# EU AI Act Art 15 (cybersecurity) problem.
BY_CATEGORY = {
    "secrets": ["POPIA-19", "EUAI-15"],
    "injection": ["POPIA-19", "EUAI-15"],
    "authentication": ["POPIA-19", "EUAI-15"],
    "authorization": ["POPIA-19", "EUAI-15"],
    "cryptography": ["POPIA-19", "EUAI-15"],
    "transport": ["POPIA-19", "EUAI-15"],
    "configuration": ["POPIA-19"],
    "dependencies": ["POPIA-19", "EUAI-15"],
    "privacy": ["POPIA-19"],
    "data-egress": ["POPIA-20", "POPIA-21", "POPIA-72"],
    "ai-provider": ["POPIA-21", "POPIA-72", "ISO-B.10.3"],
    "ai-risk": ["EUAI-15", "ISO-B.6.2.6"],
}

# Things a code scan can never establish. They appear on every report so nobody mistakes a PASS for
# compliance.
ORGANISATIONAL = [
    ("POPIA s55", "An Information Officer is registered with the Information Regulator."),
    ("POPIA s21", "A written contract with security terms exists for every service in 'Where data goes'."),
    ("POPIA s72", "Each service outside South Africa has a documented transfer basis."),
    ("POPIA s22", "A breach-notification procedure exists and has an owner."),
    ("POPIA s14", "Retention periods are defined for each kind of personal information, including logs and backups."),
    ("EU AI Act Art 6/Annex III", "Each AI feature has been classified for risk; the result is recorded."),
    ("EU AI Act Art 50", "Users are told when they are dealing with an AI system or AI-generated content."),
    ("ISO/IEC 42001 B.5.2*", "An AI system impact assessment has been done for each AI feature."),
    ("ISO/IEC 42001 B.2.2*", "An approved AI policy exists (TForge's is being written)."),
    ("ISO/IEC 42001 B.6.2.8*", "AI calls are logged: model, provider, time, user, outcome, kept for a defined period."),
    ("Penetration test", "An independent penetration test has been done before go-live (planned once paid tools are approved)."),
]


def clauses_for(f: Finding) -> list[str]:
    return f.regulations or BY_CATEGORY.get(f.category, [])
