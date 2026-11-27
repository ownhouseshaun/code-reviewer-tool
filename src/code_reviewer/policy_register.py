"""Every document the reviewer has been given, and exactly how each review applies it.

Nothing given to the tool may be silently ignored: every file in policies/ must have an entry here (a test fails
otherwise), and each report lists them all with a fingerprint (SHA-256) of the file that was used, so an auditor
can prove which version applied. A document that is not mapped, or not applied yet, says so plainly.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

APPLIED, PARTLY, NOT_YET, REFERENCE, NOT_MAPPED = "APPLIED", "PARTLY APPLIED", "NOT YET APPLIED", "REFERENCE", "NOT MAPPED"

# (file name pattern, document, status, how it is applied)
REGISTER = [
    (r"laws/popia-act-4-of-2013\.pdf$", "POPIA (Act 4 of 2013)", PARTLY,
     "Sections checked in code: s10, s14, s19, s20, s21, s22, s72; s26, s34 and s55 through the profile and "
     "notifications. Every remaining section is being mapped (improvement plan, Phase 2)."),
    (r"laws/eu-ai-act-.*\.pdf$", "EU AI Act (Regulation 2024/1689, consolidated text)", PARTLY,
     "Articles checked in code: Art 12 (record-keeping), Art 15 (robustness, cybersecurity), Art 50 (transparency); "
     "Art 6/Annex III as a notification. Art 5 screening, risk classification and the remaining duties: Phase 2."),
    (r"frameworks/nist-ai-rmf-1\.0\.pdf$", "NIST AI RMF 1.0 (AI 100-1)", NOT_YET,
     "Govern, Map, Measure and Manage with every category and subcategory are being mapped (Phase 2)."),
    (r"frameworks/nist-ai-rmf-to-iso-42001-crosswalk\.pdf$", "NIST AI RMF to ISO/IEC 42001 crosswalk", NOT_YET,
     "Will link each NIST item to its ISO 42001 clause so one finding shows both (Phase 2)."),
    (r"guides/iso-42001-overview-guide-unofficial\.pdf$", "ISO 42001 overview guide (third party)", REFERENCE,
     "Orientation only. It is a summary, not the standard, so it is never cited as a clause."),
    (r"templates/iso-42001-governance-docs-samples/.*\.pdf$", "ISO 42001 template", NOT_YET,
     "Becomes a per-project checklist (Phase 2)."),
    (r"templates/iso-42001-governance-docs-samples/README\.txt$", "ISO 42001 templates: source note", REFERENCE,
     "Where the templates came from."),
    (r"tforge/.+", "TForge policy", NOT_YET, "Each 'must' and 'must not' becomes a check (Phase 2)."),
]
ISO_ROW = ("ISO/IEC 42001:2023, ISO/IEC 27001:2022, ISO 9001:2015 (texts not stored: copyright)", APPLIED,
           "All 221 clauses and Annex A controls are listed on every report with how they are covered. Numbers and "
           "titles were verified against the official texts on 2026-11-27.")


def entry_for(rel: str):
    return next(((doc, st, how) for pat, doc, st, how in REGISTER if re.search(pat, rel)), None)


def rows(policies_dir: Path | None) -> list[dict]:
    out = []
    base = Path(policies_dir) if policies_dir else None
    files = sorted(p for p in base.rglob("*") if p.is_file() and p.name != "README.md" and not p.name.startswith(".")) \
        if base and base.exists() else []
    for p in files:
        rel = p.relative_to(base).as_posix()
        doc, st, how = entry_for(rel) or (rel, NOT_MAPPED, "Not mapped yet: the review cannot vouch for it.")
        out.append({"file": rel, "document": doc, "status": st, "how": how,
                    "sha256": hashlib.sha256(p.read_bytes()).hexdigest()[:16]})
    out.append({"file": "-", "document": ISO_ROW[0], "status": ISO_ROW[1], "how": ISO_ROW[2], "sha256": "-"})
    if not any(r["file"].startswith("tforge/") for r in out):
        out.append({"file": "tforge/", "document": "TForge internal policies (AI, privacy, infosec, acceptable use)",
                    "status": "NOT CHECKED", "how": "None supplied yet. Policy checks are not run and never counted "
                    "as passed.", "sha256": "-"})
    return out
