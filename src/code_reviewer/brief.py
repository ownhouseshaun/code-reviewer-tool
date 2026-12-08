"""The project brief: what a new project is, who it is for and what it must get right, before any code exists.

A new project starts with this brief instead of a code upload. The questions follow how established teams start a
product: the customer problem, goals, non-goals and success measures of a product requirements document and of
Amazon's "working backwards" PR/FAQ; the security and privacy requirements set at inception (Microsoft SDL
requirements phase, NIST SSDF PO.1, ISO/IEC 27001 A.5.8); the application risk profile of OWASP SAMM; POPIA's
conditions for lawful processing and its personal information impact assessment; the EU AI Act's prohibited and
high-risk uses and the ISO/IEC 42001 / 42005 AI impact assessment; and the ISO/IEC 25010 quality targets.

From the answers the brief produces, without AI and the same way every time:
- advice: what is missing, unclear or contradictory, and what needs a decision before design;
- a product and development plan, phase by phase, with the security, privacy and AI steps the answers call for;
- the project profile the Code Reviewer uses once code exists.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from . import timefmt

# --- the questions -------------------------------------------------------------------------------------------

ESSENTIAL, RECOMMENDED, OPTIONAL = "essential", "recommended", "optional"
LEVELS = {  # key: (heading, colour used by the app)
    "stop": ("Stop: this must not be built as described", "fail"),
    "must": ("Settle before design starts", "fail"),
    "should": ("Should be answered or fixed", "warn"),
    "consider": ("Worth considering", "muted"),
}
LEVEL_ORDER = list(LEVELS)


@dataclass(frozen=True)
class Q:
    key: str
    label: str
    kind: str                  # text | long | choice | multi | yesno
    help: str = ""             # why it is asked, with the standard or law it serves
    options: tuple = ()        # (value, label) pairs for choice and multi
    need: str = RECOMMENDED    # essential | recommended | optional
    when: str = ""             # only asked when this condition holds (see _conditions)
    placeholder: str = ""


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    intro: str
    questions: tuple


NONE = ("none", "None of these")

SECTIONS: tuple[Section, ...] = (
    Section("product", "1. The product", "Start from the people who have the problem, not the technology "
            "(Amazon's \"working backwards\"). Every later answer, and the plan, is measured against this section.", (
        Q("summary", "In one sentence, what is it and who is it for?", "text", "Becomes the project description in "
          "every review and the first line of the plan.", need=ESSENTIAL,
          placeholder="An online portal where policyholders submit and track insurance claims"),
        Q("problem", "What problem does it solve, and for whom?", "long", "Describe the people and the problem they "
          "have today, what it costs them and how they cope now. Without a clear problem a product is easily built "
          "and then not used.", need=ESSENTIAL),
        Q("evidence", "How do you know it is needed?", "long", "Who asked for it, complaints, numbers, a regulation "
          "or a contract. Evidence keeps the first release on what matters."),
        Q("goals", "What does success look like? Give measurable targets.", "long", "For example \"claims settled "
          "in 2 days instead of 10\" or \"500 active users by June\". Targets with numbers can be checked after "
          "launch; vague goals cannot.", need=ESSENTIAL),
        Q("non_goals", "What will it deliberately not do, at least in the first release?", "long", "Naming what is "
          "out of scope stops the project growing without anyone deciding it (the non-goals of a design doc)."),
        Q("owner", "Business owner", "text", "The person accountable for the product, who signs off risks and "
          "exceptions. Becomes the owner in the project profile; without one, nobody can accept a known issue.",
          need=ESSENTIAL, placeholder="Name and role"),
        Q("team", "Who will build it?", "text", "", placeholder="TForge platform team; a contractor for the mobile app"),
        Q("target_date", "When must the first release be live?", "text", "A date (YYYY-MM-DD) or a month.",
          placeholder="2027-03-31"),
        Q("constraints", "Constraints", "long", "Budget, fixed deadlines, systems or technology it must work with, "
          "people available.", need=OPTIONAL),
    )),
    Section("users", "2. Who uses it and how they get in", "Who the users are decides how exposed the system is and "
            "which access checks every review enforces (the application risk profile of OWASP SAMM).", (
        Q("audience", "Who will use it?", "choice", "External use makes the system internet-facing: the review treats "
          "injection, login and settings findings more strictly and requires security headers and rate limiting.",
          (("internal", "Internal: TForge or client staff only"), ("external", "External: customers, partners or "
           "the public"), ("both", "Both internal and external")), need=ESSENTIAL),
        Q("user_groups", "User groups", "multi", "Children brings POPIA s34 and s35: a parent's or guardian's consent.",
          (("staff", "Staff"), ("customers", "Customers with accounts"), ("partners", "Partners or suppliers "
           "(brokers, agents, vendors)"), ("public", "The public (no account needed)"), ("children", "Children "
           "(under 18)")), need=ESSENTIAL),
        Q("roles", "Roles and what each may do", "long", "One line per role, as \"Role: what it may do\". This becomes "
          "the access-control matrix: every page and action must check the role and, for records, who owns them.",
          need=ESSENTIAL, placeholder="Customer: submit and see own claims\nAssessor: see assigned claims, approve up "
          "to R50 000\nAdmin: manage users and settings"),
        Q("user_count", "How many users?", "choice", "Sizes the hosting, the support and the load testing.",
          (("small", "Fewer than 50"), ("medium", "50 to 1 000"), ("large", "1 000 to 100 000"),
           ("huge", "More than 100 000"))),
        Q("regions", "Where are its users?", "multi", "EU users bring the GDPR: the review adds GDPR articles to "
          "privacy and data-transfer findings.", (("ZA", "South Africa"), ("AFRICA", "Other African countries"),
           ("EU", "European Union / EEA"), ("UK", "United Kingdom"), ("US", "United States"), ("OTHER", "Elsewhere")),
          need=ESSENTIAL),
        Q("sign_in", "How will users sign in?", "multi", "Decides the login requirements in the plan: password "
          "storage, lockout, sessions.", (("none", "No sign-in (public pages only)"), ("password", "Email and "
          "password"), ("sso", "Company single sign-on (Microsoft Entra ID, Google Workspace)"), ("social", "Social "
          "login (Google, Apple, Facebook)"), ("otp", "One-time code or magic link"), ("api_key", "API keys (other "
          "systems)")), need=ESSENTIAL),
        Q("mfa_admin", "Will admins and staff need a second factor (MFA) to sign in?", "yesno", "Admin accounts are "
          "the most valuable to an attacker; MFA on them is a baseline control (ISO/IEC 27001 A.8.5, CISA Secure by "
          "Design).", need=ESSENTIAL),
    )),
    Section("scope", "3. What it does", "Keep the first release small: what users must have on day one, and what "
            "can wait.", (
        Q("mvp_features", "Must-have features for the first release", "long", "One per line. Each becomes a build "
          "item in the plan, with its own tests.", need=ESSENTIAL,
          placeholder="Submit a claim with photos\nTrack the claim's status\nAssessor approves or declines"),
        Q("later_features", "Features for later releases", "long", "One per line. Listed in the plan's later phase "
          "so they are neither forgotten nor squeezed into the first release."),
        Q("capabilities", "Will it do any of these?", "multi", "Each one adds specific security requirements to the "
          "plan, for example that nobody may approve their own request.",
          (("uploads", "Accept file uploads"), ("exports", "Export or download data (CSV, PDF, reports)"),
           ("bulk", "Bulk actions (change or delete many records at once)"), ("approvals", "Approvals or sign-offs"),
           ("payments", "Take payments"), ("messages", "Send email or SMS"), ("api", "Offer an API to other systems"),
           ("jobs", "Run scheduled or background jobs"), NONE)),
    )),
    Section("data", "4. Information it handles (POPIA)", "POPIA's conditions for lawful processing apply before any "
            "code is written: why information is needed, where it comes from, how long it is kept and who receives it.", (
        Q("data_kinds", "What information about people will it hold?", "multi", "Special information (POPIA s26) and "
          "children's information (s34) may only be processed on specific grounds; card payments bring PCI DSS.",
          (("none", "No information about people"), ("contact", "Names and contact details"), ("id_numbers", "ID or "
           "passport numbers"), ("financial", "Financial (bank details, salaries, credit, income)"), ("cards", "Card "
           "payments"), ("health", "Health or medical"), ("special", "Other special information (religion, race, "
           "biometrics, criminal record, sex life, political or union membership)"), ("children", "Children's "
           "information"), ("location", "Location tracking"), ("hr", "Employee or HR records")), need=ESSENTIAL),
        Q("data_purpose", "Why does it need this information?", "long", "POPIA s13: information may only be collected "
          "for a specific, defined purpose; anything the purpose does not need should not be collected (s10).",
          need=ESSENTIAL, when="personal"),
        Q("data_sources", "Where will the information come from?", "multi", "POPIA s12: collect it from the person "
          "unless an exception applies; s18: tell them what is collected and why.",
          (("person", "From the person directly"), ("internal", "From other TForge or client systems"),
           ("third_party", "From third parties (credit bureaus, data providers, partners)")),
          need=ESSENTIAL, when="personal"),
        Q("data_volume", "How many people's information?", "choice", "Large volumes raise the harm of a breach and "
          "call for a fuller impact assessment.", (("small", "Fewer than 1 000"), ("medium", "1 000 to 100 000"),
           ("large", "More than 100 000")), when="personal"),
        Q("retention", "How long is it kept, and how is it deleted?", "long", "POPIA s14: records may not be kept "
          "longer than the purpose needs. The plan adds a deletion job for each period.", need=ESSENTIAL,
          when="personal", placeholder="Claims: 5 years after closure, then deleted by a monthly job"),
        Q("sharing", "Which other organisations receive any of it?", "long", "Each one needs an agreement (POPIA s21 "
          "for operators that process it for you).", when="personal"),
        Q("special_ground", "Which ground allows the special information to be processed?", "choice", "POPIA s26 "
          "prohibits processing special personal information unless a ground in s27 to s33 applies.",
          (("consent", "The person's explicit consent"), ("law", "Required by law"), ("rights", "Needed to "
           "establish or defend a right in law"), ("specific", "A specific authorisation in POPIA s28 to s33 (for "
           "example health information processed by a medical scheme)"), ("unsure", "Not sure yet")),
          need=ESSENTIAL, when="special"),
        Q("children_consent", "How will a parent's or guardian's consent be obtained?", "long", "POPIA s35: children's "
          "information needs the prior consent of a competent person (or another ground in s35).",
          need=ESSENTIAL, when="children"),
        Q("marketing", "Will it send direct marketing (email, SMS, calls)?", "yesno", "POPIA s69: electronic direct "
          "marketing needs prior consent (opt-in), and every message must offer a way to opt out.",
          need=ESSENTIAL, when="personal"),
        Q("marketing_consent", "How is marketing consent recorded, and how do people opt out?", "long", "POPIA s69 "
          "and the 2025 regulation amendments: consent must be recorded so it can be shown later.",
          need=ESSENTIAL, when="marketing"),
        Q("automated_decisions", "Will it decide about people automatically (approve, decline, score, rank) with no "
          "person deciding?", "yesno", "POPIA s71: nobody may be subject to a decision with legal or similar effect "
          "based only on automated processing, except with safeguards.", need=ESSENTIAL, when="personal"),
        Q("decision_safeguards", "How can people challenge an automated decision, and who reviews it?", "long",
          "POPIA s71(3): the person must be able to make representations, and be given enough information about "
          "the logic to do so.", need=ESSENTIAL, when="automated"),
    )),
    Section("ai", "5. AI", "AI features are screened against the EU AI Act (as a benchmark, and binding for EU users) "
            "and ISO/IEC 42001 before design starts.", (
        Q("uses_ai", "Will it use AI (for example a language model)?", "yesno", "If the code later talks to an AI "
          "provider without this, every review reports undeclared AI use.", need=ESSENTIAL),
        Q("ai_purpose", "What will the AI do, and what will it not be allowed to do?", "long", "Its intended use and "
          "limits (ISO/IEC 42005). The plan's AI controls follow from this.", need=ESSENTIAL, when="ai"),
        Q("ai_providers", "AI providers", "text", "Becomes the approved providers list: any other provider found in "
          "the code is a HIGH finding.", need=ESSENTIAL, when="ai", placeholder="Anthropic"),
        Q("ai_models", "AI models", "text", "Becomes the approved models list: any other model named in the code is "
          "a HIGH finding.", when="ai", placeholder="claude-opus-5-5"),
        Q("ai_personal", "Will personal information be sent to the AI?", "yesno", "The AI provider then processes it "
          "for you (POPIA s21) and, if abroad, it is a cross-border transfer (s72).", need=ESSENTIAL, when="ai"),
        Q("ai_acts", "Can the AI act on its own (change records, send messages, spend money), not only suggest?",
          "yesno", "An AI that acts needs limits and approvals (OWASP Top 10 for LLM applications: excessive "
          "agency).", need=ESSENTIAL, when="ai"),
        Q("ai_human_review", "Will a person check AI output before it affects someone?", "yesno", "Human oversight "
          "(EU AI Act Art 14, ISO/IEC 42001).", need=ESSENTIAL, when="ai"),
        Q("ai_disclosure", "Will users be told when they deal with AI, and AI-made content be labelled?", "yesno",
          "Transparency (EU AI Act Art 50).", need=ESSENTIAL, when="ai"),
        Q("ai_high_risk", "Will the AI be used for any of these?", "multi", "The high-risk uses in Annex III of the "
          "EU AI Act. They need an AI impact assessment and strict controls.",
          (("employment", "Hiring, promotion, firing or monitoring workers"), ("credit", "Credit scoring, or "
           "insurance pricing and eligibility"), ("services", "Access to public services, benefits or essential "
           "services"), ("education", "Education: admissions, grading, exam monitoring"), ("biometrics", "Identifying "
           "people by face, voice or other biometrics"), ("justice", "Law enforcement, migration or courts"),
           ("infrastructure", "Safety of critical infrastructure (power, water, traffic)"), NONE),
          need=ESSENTIAL, when="ai"),
        Q("ai_prohibited", "Will it do any of these?", "multi", "Prohibited AI practices under Article 5 of the EU AI "
          "Act. Any of them stops the project.",
          (("social_scoring", "Score people's behaviour or traits to treat them worse in unrelated situations"),
           ("manipulation", "Manipulate people, or exploit their age, disability or money problems, to change "
            "their behaviour harmfully"), ("emotion_work", "Recognise the emotions of employees or students"),
           ("face_scraping", "Build face-recognition databases from scraped images"), ("crime_prediction", "Predict "
            "crimes from personality or profiling alone"), ("biometric_categorisation", "Infer race, religion, "
            "politics or sexual orientation from biometric data"), NONE), need=ESSENTIAL, when="ai"),
    )),
    Section("connections", "6. Outside services and other systems", "Every outside service is a company that sees "
            "the data; every connection is a way in.", (
        Q("services", "Outside services it will send data to", "long", "One per line as \"purpose: company\", or "
          "\"none\". The companies become the approved services: any other service found in the code is a HIGH "
          "finding.", need=ESSENTIAL, placeholder="Email: Postmark\nSMS: Clickatell\nPayments: PayFast"),
        Q("systems", "Other systems it connects to", "long", "Internal or client systems it reads from or writes to. "
          "Each connection is an entry point in the threat model."),
    )),
    Section("tech", "7. Technology and hosting", "Decided early, because they set who patches, backs up and monitors "
            "the system, and whether data leaves South Africa.", (
        Q("stack", "Planned languages and frameworks", "text", "Checked against the approved stack (current, "
          "supported Node.js and Python versions).", placeholder="Python + FastAPI, React, PostgreSQL"),
        Q("hosting", "Where will it run?", "choice", "Decides who handles backups, patching and monitoring.",
          (("tforge", "TForge's own servers"), ("cloud", "Public cloud (AWS, Azure, Google Cloud)"), ("client", "The "
           "client's infrastructure"), ("undecided", "Not decided yet")), need=ESSENTIAL),
        Q("hosting_region", "In which country will the data be stored?", "choice", "Outside South Africa, POPIA s72 "
          "needs a lawful basis before personal information is transferred.",
          (("ZA", "South Africa"), ("EU", "European Union"), ("US", "United States"), ("OTHER", "Elsewhere"),
           ("undecided", "Not decided yet")), need=ESSENTIAL),
        Q("transfer_basis", "What allows the information to go outside South Africa?", "choice", "POPIA s72 lists the "
          "grounds for a cross-border transfer.", (("adequate", "The country has adequate protection law (for "
           "example the EU)"), ("agreement", "A binding agreement with the recipient"), ("consent", "The person's "
           "consent"), ("contract", "Needed for a contract with the person"), ("unsure", "Not sure yet")),
          need=ESSENTIAL, when="abroad"),
        Q("repository", "Where will the code live?", "choice", "The Code Reviewer reviews every change from there.",
          (("bitbucket", "Bitbucket"), ("github", "GitHub"), ("other", "Elsewhere"), ("undecided", "Not decided "
           "yet"))),
    )),
    Section("quality", "8. Quality targets (ISO/IEC 25010)", "Agreed targets are what testing before launch checks "
            "against.", (
        Q("availability", "How available must it be?", "choice", "", (("office", "Office hours only"), ("p99", "99% "
          "(about 7 hours down a month)"), ("p999", "99.9% (about 45 minutes down a month)"), ("higher", "More than "
          "99.9%"))),
        Q("rto", "If it fails, how long may it be down?", "choice", "The recovery time objective.",
          (("hour", "Less than an hour"), ("day", "The same working day"), ("next", "The next working day"),
           ("days", "Several days"))),
        Q("rpo", "How much recent data could you afford to lose?", "choice", "The recovery point objective; it "
          "decides how often backups run.", (("none", "None"), ("hour", "Up to an hour"), ("day", "Up to a day"),
           ("more", "More than a day"))),
        Q("performance", "Speed expectations", "text", "", need=OPTIONAL,
          placeholder="Pages load within 2 seconds with 200 people using it at once"),
        Q("accessibility", "Must it meet accessibility standards (WCAG 2.2 AA)?", "yesno", "Expected for public "
          "systems and by many clients; checked before launch."),
        Q("languages", "Languages the interface needs", "text", "", need=OPTIONAL, placeholder="English, isiZulu"),
    )),
    Section("obligations", "9. Rules and obligations", "Industries with their own laws and regulators need a "
            "compliance check before design.", (
        Q("sector", "Does it fall in any of these areas?", "multi", "Each brings its own laws and regulators; the plan "
          "adds a compliance check for each.", (("credit", "Lending or credit"), ("insurance", "Insurance or "
           "financial advice"), ("health", "Health"), ("payments", "Payments"), ("public", "Government or the public "
           "sector"), ("education", "Education"), NONE)),
        Q("client_requirements", "Client or contract requirements", "long", "Standards or tests a client or contract "
          "requires.", need=OPTIONAL, placeholder="ISO 27001 alignment and a yearly penetration test"),
    )),
    Section("operations", "10. Running it after launch", "Who keeps it running once the project team has moved on.", (
        Q("support_owner", "Who supports it after launch?", "text", "Somebody must own fixes, updates and user "
          "questions once it is live."),
        Q("backups", "Backups", "choice", "A backup only counts once a restore has been tested (in the plan before "
          "launch).", (("host", "Handled by the hosting provider"), ("own", "Our own backup process"),
           ("undecided", "Not decided yet"))),
        Q("incident_contact", "Who is called when something goes wrong or information leaks?", "text", "POPIA s22: "
          "the Information Regulator and the people affected must be told about a breach as soon as reasonably "
          "possible. Somebody must own that."),
    )),
)

WHEN = {  # shown next to a question that is only needed in some projects
    "personal": "it holds information about people",
    "special": "it holds health or other special information",
    "children": "children use it or it holds children's information",
    "marketing": "it sends direct marketing",
    "automated": "it decides about people automatically",
    "ai": "it uses AI",
    "abroad": "personal information is stored or sent outside South Africa",
}
QUESTIONS: dict[str, Q] = {q.key: q for s in SECTIONS for q in s.questions}
SECTION_OF: dict[str, Section] = {q.key: s for s in SECTIONS for q in s.questions}
MAX_TEXT, MAX_LONG = 300, 4000


# --- reading answers -----------------------------------------------------------------------------------------

def from_form(form) -> dict:
    """The brief from a submitted form. Unknown options are dropped; text is trimmed to a sane length."""
    out: dict = {}
    for q in QUESTIONS.values():
        if q.kind == "multi":
            allowed = {v for v, _ in q.options}
            vals = form.getlist(q.key) if hasattr(form, "getlist") else (form.get(q.key) or [])
            out[q.key] = [v for v in dict.fromkeys(str(x) for x in vals) if v in allowed]
        elif q.kind == "choice":
            v = str(form.get(q.key) or "")
            out[q.key] = v if v in {o for o, _ in q.options} else ""
        elif q.kind == "yesno":
            v = str(form.get(q.key) or "")
            out[q.key] = v if v in ("yes", "no") else ""
        else:
            limit = MAX_LONG if q.kind == "long" else MAX_TEXT
            out[q.key] = str(form.get(q.key) or "").replace("\r\n", "\n").strip()[:limit]
    return out


def _set(b: dict, key: str) -> set[str]:
    v = b.get(key) or []
    return set(v) if isinstance(v, list) else set()


def _yes(b: dict, key: str) -> bool:
    return b.get(key) == "yes"


def _lines(text: str) -> list[str]:
    return [ln.strip(" -*•\t") for ln in (text or "").splitlines() if ln.strip(" -*•\t")]


def answered(b: dict, key: str) -> bool:
    v = b.get(key)
    return bool(v) if not isinstance(v, str) else bool(v.strip())


def _conditions(b: dict) -> dict[str, bool]:
    kinds = _set(b, "data_kinds")
    personal = bool(kinds - {"none"})
    children = "children" in kinds or "children" in _set(b, "user_groups")
    abroad = personal and (b.get("hosting_region") in ("EU", "US", "OTHER") or
                           (_yes(b, "uses_ai") and _yes(b, "ai_personal")))
    return {"": True, "personal": personal, "ai": _yes(b, "uses_ai"), "special": bool(kinds & {"health", "special"}),
            "children": personal and children, "marketing": personal and _yes(b, "marketing"),
            "automated": personal and _yes(b, "automated_decisions"), "abroad": abroad}


def applies(q: Q, b: dict, cond: dict | None = None) -> bool:
    return (cond or _conditions(b))[q.when]


def progress(b: dict) -> dict:
    """How complete the brief is: essential questions answered, overall and per section."""
    cond = _conditions(b)
    per = {}
    for s in SECTIONS:
        need = [q for q in s.questions if q.need == ESSENTIAL and applies(q, b, cond)]
        per[s.key] = (sum(answered(b, q.key) for q in need), len(need))
    done, total = sum(d for d, _ in per.values()), sum(t for _, t in per.values())
    return {"done": done, "total": total, "sections": per, "complete": done == total}


# --- advice --------------------------------------------------------------------------------------------------

def _item(level: str, key: str, text: str, why: str = "") -> dict:
    s = SECTION_OF.get(key)
    return {"level": level, "key": key, "section": s.title if s else "", "anchor": s.key if s else "", "text": text,
            "why": why}


def _words(text: str) -> int:
    return len(re.findall(r"\w+", text or ""))


def _label(key: str, value: str) -> str:
    return dict(QUESTIONS[key].options).get(value, value)


def advice(b: dict) -> list[dict]:
    """What is missing, thin or contradictory, and what needs a decision before design. Same answers, same advice."""
    cond = _conditions(b)
    out: list[dict] = []
    kinds, groups, caps = _set(b, "data_kinds"), _set(b, "user_groups"), _set(b, "capabilities")
    personal, ai = cond["personal"], cond["ai"]

    # 1. Unanswered questions that apply to this project.
    for q in QUESTIONS.values():
        if not applies(q, b, cond) or answered(b, q.key):
            continue
        if q.need == ESSENTIAL:
            out.append(_item("must", q.key, f"Not answered: {q.label}", q.help))
        elif q.need == RECOMMENDED:
            out.append(_item("should", q.key, f"Not answered: {q.label}", q.help))

    # 2. Answers that contradict each other.
    for key in ("capabilities", "ai_high_risk", "ai_prohibited", "sector"):
        if "none" in _set(b, key) and len(_set(b, key)) > 1:
            out.append(_item("must", key, f"\"{QUESTIONS[key].label}\" has \"None of these\" ticked together with "
                             "other answers. Untick one of them."))
    if "none" in kinds and len(kinds) > 1:
        out.append(_item("must", "data_kinds", "\"No information about people\" is ticked together with kinds of "
                         "personal information. Untick one of them."))
    external_groups = groups & {"customers", "partners", "public", "children"}
    if b.get("audience") == "internal" and external_groups:
        out.append(_item("must", "audience", "It is marked internal (staff only), but the user groups include "
                         + ", ".join(sorted(external_groups)) + ". Choose external or both, or correct the groups.",
                         "Internal or external decides how strictly every review treats exposed code."))
    if b.get("audience") == "external" and groups == {"staff"}:
        out.append(_item("must", "audience", "It is marked external, but the only user group is staff. Add the "
                         "outside groups, or mark it internal."))
    if "children" in groups and "children" not in kinds and "none" not in kinds:
        out.append(_item("must", "data_kinds", "Children use it, so it holds children's information: tick it.",
                         "POPIA s34 and s35: children's information needs a parent's or guardian's consent."))
    if "children" in groups and "none" in kinds:
        out.append(_item("must", "data_kinds", "Children use it, but no information about people is ticked. "
                         "Accounts and activity of children are children's information."))
    if b.get("uses_ai") == "no" and (answered(b, "ai_providers") or answered(b, "ai_models")):
        out.append(_item("should", "uses_ai", "AI providers or models are filled in, but the project is marked as "
                         "not using AI. Correct one of them."))
    if personal and _set(b, "sign_in") == {"none"}:
        out.append(_item("must", "sign_in", "It holds personal information but nobody signs in, so anyone could "
                         "reach it. Choose a sign-in method, or confirm the information shown is public.",
                         "POPIA s19: appropriate measures must prevent unauthorised access."))
    if "payments" in caps and "cards" not in kinds:
        out.append(_item("should", "data_kinds", "It takes payments, but card payments are not ticked under the "
                         "information it holds. Tick it if customers pay by card.", "Card payments bring PCI DSS."))
    if (caps & {"payments", "messages"}) and (b.get("services", "").strip().lower() in ("none", "n/a", "-")):
        out.append(_item("should", "services", "It takes payments or sends email or SMS, but no outside service is "
                         "listed. Name the providers (each is checked in every review)."))

    # 3. Answers too thin to plan from.
    if answered(b, "summary") and _words(b["summary"]) < 6:
        out.append(_item("should", "summary", "The one-line summary is very short. Say what it is and who it is for."))
    if answered(b, "problem") and _words(b["problem"]) < 15:
        out.append(_item("should", "problem", "The problem description is thin. Say who has the problem today, "
                         "what it costs them and how they cope now."))
    if answered(b, "goals") and not re.search(r"\d", b["goals"]):
        out.append(_item("should", "goals", "None of the goals has a number, so success cannot be measured after "
                         "launch. Add targets such as \"from 10 days to 2\" or \"500 users by June\"."))
    features = _lines(b.get("mvp_features", ""))
    if len(features) > 12:
        out.append(_item("consider", "mvp_features", f"The first release has {len(features)} must-have features. "
                         "Large first releases are late more often: consider moving some to later releases."))
    elif len(features) == 1 and len(features[0]) > 200:
        out.append(_item("should", "mvp_features", "List the features one per line, so each becomes its own build "
                         "item with its own tests."))
    roles = _lines(b.get("roles", ""))
    if roles:
        if not any(re.search(r"(?i)admin|manag|superuser|owner|settings|users", r) for r in roles):
            out.append(_item("should", "roles", "No role manages users or settings. Every system has one, and it is "
                             "the most powerful account: name it and what it may do."))
        named_groups = groups - {"public"}
        if len(roles) < len(named_groups):
            out.append(_item("should", "roles", f"There are {len(named_groups)} user groups with accounts but only "
                             f"{len(roles)} role(s). Give each group at least one role and what it may do."))
    if personal and answered(b, "retention") and not re.search(
            r"(?i)\d|year|month|week|day|until|after|never", b["retention"]):
        out.append(_item("should", "retention", "The retention answer gives no period. Say how long each kind of "
                         "record is kept.", "POPIA s14."))
    target = b.get("target_date", "")
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", target.strip())
    if m:
        try:
            if date(*map(int, m.groups())) < timefmt.now().date():
                out.append(_item("should", "target_date", f"The target date {target} has already passed."))
        except ValueError:
            out.append(_item("should", "target_date", f"\"{target}\" is not a real date."))

    # 4. Decisions the law or the risk calls for before design.
    prohibited = _set(b, "ai_prohibited") - {"none"}
    if ai and prohibited:
        out.append(_item("stop", "ai_prohibited", "Prohibited AI practice: " + "; ".join(
            _label("ai_prohibited", p) for p in sorted(prohibited)) + ". This must not be built.",
            "EU AI Act Art 5 (in force since 2 February 2025). TForge treats any prohibited practice as a "
            "BLOCKER, whether or not EU users are involved."))
    high = _set(b, "ai_high_risk") - {"none"}
    if ai and high:
        out.append(_item("must", "ai_high_risk", "High-risk AI use: " + "; ".join(
            _label("ai_high_risk", h) for h in sorted(high)) + ". Do an AI system impact assessment before design, "
            "and plan risk management, logging, human oversight and accuracy testing.",
            "EU AI Act Annex III and Articles 9 to 15 (binding for EU users); ISO/IEC 42001 A.5 and ISO/IEC 42005."))
        if b.get("ai_human_review") == "no":
            out.append(_item("must", "ai_human_review", "High-risk AI with no person checking its output. Add human "
                             "review before any output affects someone.", "EU AI Act Art 14."))
    if ai and _yes(b, "ai_acts") and b.get("ai_human_review") == "no":
        out.append(_item("must", "ai_acts", "The AI acts on its own and nobody checks it. Require a person's approval "
                         "for actions that change records, send messages or spend money, and limit what it can reach.",
                         "OWASP Top 10 for LLM applications: excessive agency."))
    if ai and b.get("ai_disclosure") == "no":
        out.append(_item("should", "ai_disclosure", "Users will not be told when they deal with AI. Tell them, and "
                         "label AI-made content.", "EU AI Act Art 50."))
    if ai and _yes(b, "ai_personal"):
        out.append(_item("should", "ai_personal", "Personal information goes to the AI provider. Send only what each "
                         "task needs, and put an operator agreement in place before launch.",
                         "POPIA s10 (minimality), s21 (operators) and s72 if the provider is abroad."))
    if cond["abroad"] and (cond["special"] or cond["children"]):
        adequate = b.get("hosting_region") == "EU" and not (ai and _yes(b, "ai_personal"))
        out.append(_item("should" if adequate else "must", "transfer_basis", "Special or children's information "
                         "will go outside South Africa. Unless the country has data protection law as strong as "
                         "POPIA, prior authorisation from the Information Regulator is needed before processing "
                         "starts: check with the Information Officer before design.", "POPIA s57(1)(d) and s72."))
    if b.get("special_ground") == "unsure":
        out.append(_item("must", "special_ground", "The ground for processing special information is not known yet. "
                         "Settle it with the Information Officer before design.", "POPIA s26 to s33."))
    if b.get("transfer_basis") == "unsure":
        out.append(_item("must", "transfer_basis", "The basis for sending information outside South Africa is not "
                         "known yet. Settle it before design.", "POPIA s72."))
    if personal and b.get("hosting_region") == "undecided":
        out.append(_item("should", "hosting_region", "Where the data will be stored is not decided. Settle it before "
                         "design: it decides whether POPIA s72 applies."))
    if b.get("hosting") == "undecided":
        out.append(_item("should", "hosting", "Where it will run is not decided. It decides who patches, backs up "
                         "and monitors the system."))
    if personal and "EU" in _set(b, "regions"):
        out.append(_item("should", "regions", "EU users: the GDPR applies to their information. Check whether a data "
                         "protection impact assessment and an EU representative are needed.", "GDPR Art 3(2), 27, 35."))
    if "cards" in kinds:
        out.append(_item("should", "data_kinds", "Card payments: use a payment provider's hosted page or fields so "
                         "card numbers never reach your systems. That keeps most of PCI DSS out of scope.",
                         "PCI DSS v4.0."))
    sector_notes = {
        "credit": "Lending or credit: check with compliance whether the National Credit Act applies (registration "
                  "with the National Credit Regulator, affordability assessments) before design.",
        "insurance": "Insurance or financial advice: check with compliance which FSCA rules apply (for example the "
                     "FAIS Act and the Policyholder Protection Rules).",
        "health": "Health: POPIA s32 limits who may process health information and why. Check with compliance which "
                  "health laws apply.",
        "payments": "Payments: agree the PCI DSS approach and the payment provider before design.",
        "public": "Public sector: check the client's procurement, records-keeping and PAIA requirements.",
        "education": "Education: check with compliance which education rules and client policies apply.",
    }
    for s in sorted(_set(b, "sector") - {"none"}):
        out.append(_item("should", "sector", sector_notes[s]))
    if personal and b.get("data_volume") == "large":
        out.append(_item("consider", "data_volume", "Over 100 000 people's information: a breach would be serious. "
                         "Plan a full impact assessment, encryption of stored data and a breach rehearsal."))
    if b.get("backups") == "undecided":
        out.append(_item("should", "backups", "Backups are not decided. Decide who runs them and test a restore "
                         "before launch."))
    if b.get("availability") == "higher" and b.get("hosting") == "tforge":
        out.append(_item("consider", "availability", "More than 99.9% availability on own servers needs redundant "
                         "servers and failover. Confirm this is affordable, or lower the target."))
    if b.get("mfa_admin") == "no":
        out.append(_item("should", "mfa_admin", "Admins and staff sign in without a second factor. Admin accounts are "
                         "the first target of attackers: require MFA for them.", "ISO/IEC 27001 A.8.5."))
    if personal and not answered(b, "incident_contact"):
        for it in out:
            if it["key"] == "incident_contact":
                it["level"] = "must"   # personal information: somebody must own breach notification
    order = {lvl: i for i, lvl in enumerate(LEVEL_ORDER)}
    keys = list(QUESTIONS)
    return sorted(out, key=lambda it: (order[it["level"]], keys.index(it["key"]) if it["key"] in keys else 999))


# --- the project profile -------------------------------------------------------------------------------------

REGION_CODES = {"ZA": "ZA", "AFRICA": "AFRICA", "EU": "EU", "UK": "UK", "US": "US", "OTHER": "OTHER"}
# The profile settings the brief fills in. On a new project these come only from the brief, so the profile and the
# brief can never disagree; everything else in the profile (routes, folders to skip, notes, how test code is
# treated, the AI review switch) is set on the profile itself.
PROFILE_KEYS = ("owner", "description", "stage", "exposure", "users", "personal", "special", "children", "financial",
                "cards", "regions", "uses_ai", "providers", "models", "services", "gate")
_NAME_CHARS = re.compile(r"[^\w .&/+@-]")


def _clean_name(name: str) -> str:
    """A provider, model or company name as one safe list entry."""
    return re.sub(r"\s+", " ", _NAME_CHARS.sub(" ", name)).strip(" .-")[:60]


def _no_notes(text: str) -> str:
    """Notes in brackets ("Clickatell (bulk SMS)") are not part of a name."""
    return re.sub(r"\([^()]*\)|\[[^\[\]]*\]|\{[^{}]*\}", " ", text or "")


def _names(text: str) -> list[str]:
    """Names from a comma list."""
    out: list[str] = []
    for part in re.split(r"[,;\n]", _no_notes(text)):
        n = _clean_name(part)
        if n and n.lower() not in ("none", "n/a") and n not in out:
            out.append(n)
    return out


def service_names(text: str) -> list[str]:
    """Company names from "purpose: company" lines: "Email: Postmark" gives Postmark."""
    out: list[str] = []
    for ln in _lines(_no_notes(text)):
        if ln.strip().lower() in ("none", "n/a", "-", "nothing"):
            continue
        name = ln.rsplit(":", 1)[-1]      # "purpose: company"; a line without ":" is taken whole
        for n in _names(name):
            if n not in out:
                out.append(n)
    return out


def profile_answers(b: dict, current: dict) -> dict:
    """The project profile filled in from the brief. A question not answered yet leaves the current setting as it
    is (the defaults are the stricter ones), so a half-finished brief never makes the review more lenient."""
    kinds, groups = _set(b, "data_kinds"), _set(b, "user_groups")
    a = dict(current)
    a["stage"], a["gate"] = "new", "strict"          # a new project is strict from the first commit
    if answered(b, "owner"):
        a["owner"] = b["owner"]
    if answered(b, "summary"):
        a["description"] = b["summary"]
    outside = groups & {"customers", "partners", "public", "children"}
    if b.get("audience") in ("external", "both") or outside:
        a["exposure"] = "public"
    elif b.get("audience") == "internal":
        a["exposure"] = "internal"
    if groups:
        a["users"] = ", ".join(u for u in ("staff", "customers", "public", "children")
                               if u in groups or (u == "customers" and "partners" in groups))
    if kinds:
        personal = bool(kinds - {"none"}) or "children" in groups
        a.update(personal="y" if personal else "n", special="y" if kinds & {"health", "special"} else "n",
                 children="y" if "children" in kinds or "children" in groups else "n",
                 financial="y" if kinds & {"financial", "cards"} else "n", cards="y" if "cards" in kinds else "n")
    elif "children" in groups:
        a.update(personal="y", children="y")
    if b.get("regions"):
        a["regions"] = ", ".join(REGION_CODES[r] for r in b["regions"] if r in REGION_CODES)
    if b.get("uses_ai") == "yes":
        a["uses_ai"] = "y"
        a["providers"] = ", ".join(_names(b.get("ai_providers", "")))
        a["models"] = ", ".join(_names(b.get("ai_models", "")))
    elif b.get("uses_ai") == "no":
        a.update(uses_ai="n", providers="", models="")   # with no AI declared, any AI in the code is a finding
    if answered(b, "services"):
        a["services"] = ", ".join(service_names(b["services"]))
    return a


# --- the plan ------------------------------------------------------------------------------------------------
# Built as blocks, then written as Markdown (the download) or shown by the plan page's template (escaped there), so
# text from the brief can never become markup in either.

def _roles_table(text: str) -> list[list[str]]:
    rows = []
    for ln in _lines(text):
        role, _, may = ln.partition(":")
        rows.append([role.strip(), may.strip() or "(not described)"])
    return rows


def plan(b: dict, project_name: str, today: str) -> list[tuple]:
    cond = _conditions(b)
    kinds, groups, caps = _set(b, "data_kinds"), _set(b, "user_groups"), _set(b, "capabilities")
    personal, ai = cond["personal"], cond["ai"]
    external = b.get("audience") in ("external", "both") or bool(groups & {"customers", "partners", "public"})
    labels = lambda key: [_label(key, v) for v in (b.get(key) or []) if v != "none"]  # noqa: E731
    def one(key: str, missing: str = "(not answered yet)") -> str:
        if not answered(b, key):
            return missing
        if QUESTIONS[key].kind == "yesno":
            return "Yes" if b[key] == "yes" else "No"
        return _label(key, b[key]) if QUESTIONS[key].options else b[key]
    p = progress(b)
    adv = advice(b)
    blocks: list[tuple] = [("h1", f"Product and development plan: {project_name}")]
    blocks.append(("p", f"Drawn up by the Code Reviewer from the project brief on {today}. It changes whenever the "
                        "brief changes. No AI was used: the same answers always give the same plan."))
    blocks.append(("p", f"Brief: {p['done']} of {p['total']} essential questions answered. "
                        f"{sum(1 for a in adv if a['level'] in ('stop', 'must'))} item(s) to settle before design, "
                        f"{sum(1 for a in adv if a['level'] == 'should')} more to answer or fix (section 9)."))
    if any(a["level"] == "stop" for a in adv):
        blocks.append(("alert", "Stop: the brief describes a prohibited AI practice. Nothing below should be built "
                                "until that is removed (section 9)."))

    blocks.append(("h2", "1. The product"))
    blocks.append(("dl", [("What it is", one("summary")), ("Business owner", one("owner")),
                          ("Built by", one("team")), ("First release due", one("target_date"))]))
    blocks.append(("h3", "The problem"))
    blocks.append(("p", one("problem")))
    if answered(b, "evidence"):
        blocks.append(("h3", "Why we know it is needed"))
        blocks.append(("p", b["evidence"]))
    blocks.append(("h3", "Success measures"))
    blocks.append(("ul", _lines(b.get("goals", "")) or ["(not answered yet)"]))
    blocks.append(("h3", "Not in scope"))
    blocks.append(("ul", _lines(b.get("non_goals", "")) or ["(not answered yet: say what it will not do)"]))
    if answered(b, "constraints"):
        blocks.append(("h3", "Constraints"))
        blocks.append(("p", b["constraints"]))

    blocks.append(("h2", "2. Users and access"))
    blocks.append(("dl", [("Who uses it", one("audience")), ("User groups", ", ".join(labels("user_groups")) or
                           "(not answered yet)"), ("Number of users", one("user_count")),
                          ("Where they are", ", ".join(labels("regions")) or "(not answered yet)"),
                          ("Sign-in", ", ".join(labels("sign_in")) or "(not answered yet)"),
                          ("MFA for admins and staff", one("mfa_admin"))]))
    blocks.append(("h3", "Access-control matrix"))
    rows = _roles_table(b.get("roles", ""))
    blocks.append(("table", [["Role", "What it may do"]] + rows) if rows else ("p", "(roles not answered yet)"))
    blocks.append(("p", "Every page and action checks the role on the server, and every record is checked against "
                        "the person asking (owner or assignment), not only hidden in the interface."))

    blocks.append(("h2", "3. Scope"))
    blocks.append(("h3", "First release (must-have)"))
    blocks.append(("ul", _lines(b.get("mvp_features", "")) or ["(not answered yet)"]))
    blocks.append(("h3", "Later releases"))
    blocks.append(("ul", _lines(b.get("later_features", "")) or ["(none listed)"]))

    blocks.append(("h2", "4. Information and privacy"))
    if not personal:
        blocks.append(("p", "No information about people is planned." if "none" in kinds else
                       "(Not answered yet: what information about people it will hold.)"))
    else:
        blocks.append(("dl", [("Information held", ", ".join(labels("data_kinds"))), ("Why it is needed",
                               one("data_purpose")), ("Where it comes from", ", ".join(labels("data_sources")) or
                               "(not answered yet)"), ("How many people", one("data_volume")),
                              ("Kept for", one("retention")), ("Shared with", one("sharing", "(none listed)")),
                              ("Stored in", one("hosting_region"))]))
        duties = ["POPIA's eight conditions for lawful processing (s8 to s25): accountability, processing "
                  "limitation, purpose specification, further processing, information quality, openness, security "
                  "safeguards and the person's right of access and correction.",
                  "A personal information impact assessment before design is finished (POPIA Regulations, "
                  "regulation 4(1)(b)).",
                  "A privacy notice telling people what is collected, why and who receives it (s18).",
                  "Breach notification to the Information Regulator and the people affected (s22)."]
        if kinds & {"health", "special"}:
            duties.append("Special personal information: only on a ground in s27 to s33 "
                          f"(ground: {one('special_ground', 'not recorded yet')}).")
        if cond["children"]:
            duties.append("Children's information: a competent person's consent (s34, s35).")
        if _yes(b, "marketing"):
            duties.append("Direct marketing only with recorded opt-in consent, and an opt-out in every message (s69).")
        if _yes(b, "automated_decisions"):
            duties.append("Automated decisions about people: a way to challenge them and a person who reviews them "
                          "(s71).")
        if cond["abroad"]:
            duties.append("Transfer outside South Africa only on a s72 ground "
                          f"(ground: {one('transfer_basis', 'not recorded yet')}).")
        if "EU" in _set(b, "regions"):
            duties.append("GDPR for EU users (Art 3(2)), including a data protection impact assessment where Art 35 "
                          "requires it.")
        if "cards" in kinds:
            duties.append("PCI DSS for card payments; card numbers stay with the payment provider.")
        blocks.append(("h3", "Duties that apply"))
        blocks.append(("ul", duties))

    if ai:
        blocks.append(("h2", "5. AI"))
        high, prohibited = _set(b, "ai_high_risk") - {"none"}, _set(b, "ai_prohibited") - {"none"}
        tier = ("Prohibited (EU AI Act Art 5): must not be built" if prohibited else
                "High-risk (EU AI Act Annex III)" if high else
                "Limited risk: transparency duties (EU AI Act Art 50)" if groups & {"customers", "partners", "public",
                                                                                     "children"} else
                "Minimal risk (internal use)")
        blocks.append(("dl", [("What the AI does", one("ai_purpose")), ("Providers", one("ai_providers")),
                              ("Models", one("ai_models")), ("Risk tier", tier),
                              ("Personal information sent to it", one("ai_personal")),
                              ("Acts on its own", one("ai_acts")), ("A person checks its output",
                                                                    one("ai_human_review"))]))
        controls = ["An AI system impact assessment (ISO/IEC 42001 A.5, ISO/IEC 42005) before design.",
                    "Every AI call logged: model, provider, time, user, token usage and outcome (ISO/IEC 42001 "
                    "A.6.2.8, EU AI Act Art 12).",
                    "A refusal by the model is shown as a refusal, not as an empty answer.",
                    "Only the approved providers and models in the code (checked by every review).",
                    "Prompt-injection and jailbreak tests before launch."]
        if _yes(b, "ai_acts"):
            controls.append("The AI's tools are limited to what each task needs; actions that change records, send "
                            "messages or spend money need a person's approval.")
        if _yes(b, "ai_personal"):
            controls.append("Only the personal information each task needs is sent, under an operator agreement "
                            "with the provider.")
        if b.get("ai_disclosure") != "no":
            controls.append("Users are told when they deal with AI, and AI-made content is labelled.")
        if high:
            controls.append("High-risk duties: risk management, data governance, technical documentation, human "
                            "oversight, accuracy and robustness testing (EU AI Act Art 9 to 15).")
        blocks.append(("h3", "AI controls"))
        blocks.append(("ul", controls))

    blocks.append(("h2", "6. Security requirements"))
    level = "Level 2" if external or personal else "Level 1"
    reqs = [f"Verified against OWASP ASVS 5.0 {level} before launch.",
            "Every route requires a login unless it is deliberately public; roles are checked on the server for "
            "every action (section 2).",
            "Secrets come from the environment or a secret store, never from the code; .env files are never "
            "committed.",
            "Dependencies are locked, kept on supported versions and checked for known vulnerabilities on every "
            "change.",
            "Security events are logged (sign-ins, failed sign-ins, permission and user changes), without personal "
            "information in the logs (ISO/IEC 27001 A.8.15).",
            "All traffic is encrypted (HTTPS); stored personal information is encrypted."]
    if "password" in _set(b, "sign_in"):
        reqs.append("Passwords are hashed with argon2 or bcrypt, sign-in is rate-limited, and reset links expire.")
    reqs.append("Admins and staff sign in with a second factor (MFA).")
    if external:
        reqs.append("Internet-facing: security headers (CSP, HSTS, frame protection) and rate limiting on sign-in, "
                    "password reset and any AI endpoint.")
    capreq = {"uploads": "File uploads: type and size limits, stored outside the web root under generated names, "
                         "scanned for malware.",
              "exports": "Exports: staff-only, logged, and limited to the fields the purpose needs.",
              "bulk": "Bulk actions: limited to records the person may change, confirmed, and logged.",
              "approvals": "Approvals: nobody may approve their own request; every approval is recorded.",
              "payments": "Payments: through the payment provider's hosted page; no card numbers stored.",
              "messages": "Email and SMS: no ID numbers, passwords or other sensitive information in messages.",
              "api": "API: every call authenticated and authorised like a page; keys can be revoked.",
              "jobs": "Background jobs: run with the least access they need, and their failures alert someone."}
    reqs += [capreq[c] for c in ("uploads", "exports", "bulk", "approvals", "payments", "messages", "api", "jobs")
             if c in caps]
    blocks.append(("ul", reqs))

    blocks.append(("h2", "7. Quality targets"))
    blocks.append(("table", [["Target", "Agreed value"], ["Availability", one("availability")],
                             ["Longest acceptable outage", one("rto")], ["Data that may be lost", one("rpo")],
                             ["Speed", one("performance", "(not set)")],
                             ["Accessibility (WCAG 2.2 AA)", one("accessibility")],
                             ["Languages", one("languages", "(not set)")], ["Hosting", one("hosting")],
                             ["Backups", one("backups")]]))

    blocks.append(("h2", "8. Roadmap"))
    phase0 = ["The business owner signs off this brief.", "Every item under \"Settle before design starts\" in "
              "section 9 is resolved."]
    if personal:
        phase0 += ["Personal information impact assessment done and signed by the Information Officer.",
                   "Operator agreements (POPIA s21) with every outside service that receives personal information."]
    if cond["abroad"]:
        phase0.append("The legal basis for the transfer outside South Africa is recorded (POPIA s72).")
    if ai:
        phase0.append("AI system impact assessment done (ISO/IEC 42001 A.5).")
    for s in sorted(_set(b, "sector") - {"none"}):
        phase0.append(f"Compliance check: {_label('sector', s).lower()}.")
    blocks.append(("h3", "Phase 0: Agree the brief (before design)"))
    blocks.append(("check", phase0))
    blocks.append(("h3", "Phase 1: Design"))
    blocks.append(("check", [
        "Architecture and data-flow diagram, including every outside service and connected system.",
        "Threat model of every entry point and trust boundary (STRIDE), reviewed by a senior developer.",
        "Access-control matrix from section 2, with the record-ownership rule for each kind of record.",
        "Data model with a retention period and deletion job for each kind of record." if personal else
        "Data model.",
        "Technology chosen from the approved stack (supported language and framework versions).",
        "Repository set up with tests and the Code Reviewer running on every change (strict: fails at MED).",
        "Quality targets in section 7 agreed with the business owner.",
    ] + (["Privacy notice drafted (POPIA s18)."] if personal else [])))
    blocks.append(("h3", "Phase 2: Build the first release"))
    blocks.append(("check", [f"Build: {f} (with tests)" for f in _lines(b.get("mvp_features", ""))] +
                   ["Every security requirement in section 6 met.",
                    "Every change passes the Code Reviewer with nothing at MED or above; nothing is parked as a "
                    "known issue (new project)."]))
    blocks.append(("h3", "Phase 3: Verify before launch"))
    phase3 = ["Security test of a running test copy (for example OWASP ZAP).",
              "Load test against the speed and availability targets.",
              "A backup restored and checked.",
              "Final Code Reviewer review: Ready to release, with a senior's sign-off."]
    if ai:
        phase3.insert(1, "Prompt-injection and jailbreak tests of the AI features.")
    if _yes(b, "accessibility"):
        phase3.insert(1, "Accessibility check against WCAG 2.2 AA.")
    if personal:
        phase3.append("Privacy notice published; retention jobs tested.")
    blocks.append(("check", phase3))
    blocks.append(("h3", "Phase 4: Launch"))
    blocks.append(("check", [
        "Go-live checklist signed off by the business owner.",
        "Monitoring and alerts in place for errors, outages and failed sign-ins.",
        f"Incident and breach contact: {one('incident_contact', '(not named yet)')}.",
        f"Support after launch: {one('support_owner', '(not named yet)')}.",
    ]))
    blocks.append(("h3", "Phase 5: Run and grow"))
    blocks.append(("check", [f"Later release: {f}" for f in _lines(b.get("later_features", ""))] + [
        "Dependencies updated at least monthly; the Code Reviewer runs on every change.",
        "This brief reviewed every quarter and whenever the scope changes; the project profile follows it.",
    ] + (["Retention jobs checked: records past their period are deleted."] if personal else [])))

    blocks.append(("h2", "9. Open questions and advice"))
    if not adv:
        blocks.append(("p", "Nothing missing or contradictory was found in the brief."))
    for lvl in LEVEL_ORDER:
        items = [a for a in adv if a["level"] == lvl]
        if items:
            blocks.append(("h3", LEVELS[lvl][0]))
            blocks.append(("ul", [f"{a['text']}" + (f" ({a['why']})" if a["why"] and not a["text"].startswith(
                "Not answered") else "") + f" [{a['section']}]" for a in items]))

    blocks.append(("h2", "10. How the Code Reviewer will check this project"))
    blocks.append(("ul", [
        "The project profile is filled in from this brief: owner, who can reach it, its users, the information it "
        "holds, where its users are, its AI providers and models, and its outside services.",
        "As a new project, every review fails at MED or above from the first commit, and nothing can be parked as a "
        "known issue.",
        "Any AI provider, model or outside service in the code that this brief does not list is a HIGH finding.",
    ]))
    return blocks


_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|])")


def _md(text: str, line_start: bool = True) -> str:
    """User text as Markdown that shows exactly what was typed and can never become markup."""
    text = re.sub(r"\s*\n\s*", " ", str(text)).strip()
    text = _MD_SPECIAL.sub(r"\\\1", text)
    if not line_start:
        return text
    text = re.sub(r"^(\d+)([.)])", r"\1\\\2", text)        # 1. would start a numbered list
    return re.sub(r"^([#+\-=])", r"\\\1", text)


def to_markdown(blocks: list[tuple]) -> str:
    out: list[str] = []
    for kind, content in blocks:
        if kind in ("h1", "h2", "h3"):
            out += ["#" * int(kind[1]) + " " + _md(content, line_start=False), ""]
        elif kind == "p":
            out += [_md(content), ""]
        elif kind == "alert":
            out += [f"**{_md(content)}**", ""]
        elif kind == "ul":
            out += [f"- {_md(x)}" for x in content] + [""]
        elif kind == "check":
            out += [f"- [ ] {_md(x)}" for x in content] + [""]
        elif kind == "dl":
            out += [f"- **{_md(k)}:** {_md(v)}" for k, v in content] + [""]
        elif kind == "table":
            head, *rows = content
            out.append("| " + " | ".join(_md(c) for c in head) + " |")
            out.append("|" + "---|" * len(head))
            out += ["| " + " | ".join(_md(c) for c in r) + " |" for r in rows]
            out.append("")
    return "\n".join(out)
