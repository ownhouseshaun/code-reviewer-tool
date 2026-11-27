# Policies and regulations the reviewer checks against

The reviewer only checks a rule against a document in this folder. If the
document a rule depends on is missing, that rule reports **NOT CHECKED**, never passed.

| Folder | What it holds | Authority |
|---|---|---|
| `laws/` | POPIA (Act 4 of 2013, Government Gazette 37067); EU AI Act 2024/1689, EUR-Lex consolidated text of 27 Jul 2026 | Binding law. The EUR-Lex consolidation has no legal effect; the Official Journal text is authentic. |
| `frameworks/` | NIST AI RMF 1.0 (AI 100-1); NIST AI RMF to ISO/IEC 42001 crosswalk | Official, free. The crosswalk maps to the FDIS draft of 42001, not the final text. |
| ISO standards (not stored) | ISO/IEC 42001:2023, ISO/IEC 27001:2022, ISO 9001:2015, supplied by Stef | **Applied in full.** Every clause and Annex A control is listed in `src/code_reviewer/standards.py` with how the review covers it (automated, evidence or people). Numbers and titles were checked against the official texts, and re-verified clause by clause against the supplied PDFs on 2026-11-27 (ISO 27001: all 93 Annex A controls and clauses 4-10; ISO 42001: all 65 items; ISO 9001: all 38). The PDFs are not committed: ISO texts are copyright, and the copies supplied carry licences issued to other organisations (one is single-user, copying and networking prohibited). TForge should buy its own copies (e.g. from SABS). |
| `guides/` | ISO 42001 overview guide (third party, publisher unknown) | **Not the standard.** A summary. Use for orientation only; never cite as an ISO clause. |
| `templates/` | 5 ISO 42001 sample templates from Governance Docs | **Blank templates, not TForge policy.** Some are previews only. |
| `tforge/` | TForge's own approved policies | **Empty — still needed:** AI policy, privacy/POPIA policy, information security policy, acceptable use. |


## Verification of supplied copies (2026-11-27)

The copies of POPIA, the EU AI Act, NIST AI RMF 1.0, the NIST-to-ISO 42001 crosswalk and the ISO 42001 guide that
were supplied again on 2026-11-27 are byte-for-byte identical (SHA-256) to the files in this folder. Every report
lists each document with the fingerprint of the file used (section "Policies and documents applied").
