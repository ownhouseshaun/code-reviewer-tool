"""The project brief: what a new software project is, who it is for, what it must do, who builds it and by when.

A new project starts with this brief instead of a code upload. The questions follow how software teams start a
project: the Inception Deck (why we are here, the NOT list, the neighbours, what keeps us up at night, sizing it and
what gives when something has to); a product requirements document and a design doc (problem, goals, non-goals,
alternatives considered); MoSCoW prioritisation with T-shirt sizes; capacity planning with a focus factor; the
engineering practices of DORA and the Twelve-Factor App; and the security and privacy work set at inception (NIST SSDF,
OWASP ASVS/SAMM, POPIA, the EU AI Act, ISO/IEC 42001). Legal questions appear only when the answers make them apply.

From the answers the brief produces, without AI and the same way every time:
- advice: what is missing, unclear or contradictory, and what needs a decision before design;
- a product and development plan with a dated timeline, a sprint plan, the architecture, engineering standards,
  security, privacy and AI controls, risks and a checklist for every phase;
- the project profile the Code Reviewer uses once code exists.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import date, timedelta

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
    help: str = ""             # why it is asked, and what the answer is used for
    options: tuple = ()        # (value, label) pairs for choice and multi
    need: str = RECOMMENDED    # essential | recommended | optional
    when: str = ""             # only asked when this condition holds (see _conditions)
    placeholder: str = ""
    essential_when: str = ""   # recommended in general, essential when this condition holds


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    intro: str
    questions: tuple


NONE = ("none", "None of these")
SIZES = "(S) a few days, (M) about a week, (L) two to three weeks, (XL) a month or more"

PROJECT_TYPES = (
    ("web_app", "Web application (people use it in a browser)"),
    ("mobile", "Mobile app (iPhone and Android)"),
    ("api", "API or backend service (other systems use it)"),
    ("internal_tool", "Internal tool or automation (scripts, bots, scheduled jobs)"),
    ("platform", "Platform with several parts (for example a web app, an API and background workers)"),
    ("ai_agent", "AI assistant or agent"),
    ("data", "Data pipeline, reporting or dashboards"),
    ("desktop", "Desktop application"),
    ("library", "Library, SDK or command-line tool"),
    ("website", "Website (mostly content)"),
)

SECTIONS: tuple[Section, ...] = (
    Section("product", "1. What you are building", "Start from the people who have the problem, not the technology. "
            "Every later answer, and the plan, is measured against this section.", (
        Q("project_type", "What kind of software is it?", "choice", "Decides the architecture, the standards and the "
          "steps in the plan (a mobile app needs app-store releases; an API needs a published contract).",
          PROJECT_TYPES, need=ESSENTIAL),
        Q("summary", "In one sentence, what is it and who is it for?", "text", "Becomes the project description in "
          "every review and the first line of the plan.", need=ESSENTIAL,
          placeholder="A web app where staff book leave and managers approve it"),
        Q("problem", "What problem does it solve, and for whom?", "long", "Who has the problem today, what it costs "
          "them and how they cope now. Without a clear problem a product is easily built and then not used.",
          need=ESSENTIAL),
        Q("current_way", "How is it done today, and what is wrong with that?", "long", "The spreadsheet, the manual "
          "steps or the old system it replaces. What it replaces decides what must be moved across at launch."),
        Q("evidence", "How do you know it is needed?", "long", "Who asked for it, complaints, numbers, a regulation "
          "or a contract. Evidence keeps the first release on what matters."),
        Q("goals", "What does success look like? Give measurable targets.", "long", "One per line, each with a number "
          "and a date, for example \"leave approved within 1 day instead of 5\" or \"used by all 120 staff by "
          "June\". Targets with numbers can be checked after launch; vague goals cannot.", need=ESSENTIAL),
        Q("non_goals", "What will it deliberately not do, at least in the first release?", "long", "The NOT list. "
          "Naming what is out of scope stops the project growing without anyone deciding it."),
        Q("alternatives", "Have you looked at existing products that already do this? Why build it?", "long",
          "Buying, using an open-source product or extending a system you already have is often faster and "
          "cheaper. The plan records why building was chosen."),
        Q("owner", "Business owner", "text", "The person accountable for the product, who decides on scope and signs "
          "off risks. Becomes the owner in the project profile; without one, nobody can accept a known issue.",
          need=ESSENTIAL, placeholder="Name and role"),
        Q("constraints", "Constraints", "long", "Systems or technology it must work with, rules from a client, "
          "anything that is already decided.", need=OPTIONAL),
    )),
    Section("users", "2. Users and what they do", "Who the users are decides how exposed the system is; what they do "
            "decides the features and the tests.", (
        Q("audience", "Who will use it?", "choice", "Outside users make the system internet-facing: every review "
          "treats injection, sign-in and settings findings more strictly and requires security headers and rate "
          "limiting.", (("internal", "Internal: our own or a client's staff only"), ("external", "External: "
          "customers, partners or the public"), ("both", "Both internal and external")), need=ESSENTIAL),
        Q("user_groups", "User groups", "multi", "", (("staff", "Staff"), ("customers", "Customers with accounts"),
          ("partners", "Partners or suppliers"), ("public", "The public (no account needed)"), ("children",
          "Children (under 18)")), need=ESSENTIAL),
        Q("user_count", "How many users?", "choice", "Sizes the hosting, the support and the load testing.",
          (("small", "Fewer than 50"), ("medium", "50 to 1 000"), ("large", "1 000 to 100 000"),
           ("huge", "More than 100 000"))),
        Q("journeys", "The main things people will do with it, from start to finish", "long", "One per line, in the "
          "user's words: who does what, and what they get. Each becomes an end-to-end test that must pass before "
          "launch, and the way the business owner accepts the release.", need=ESSENTIAL,
          placeholder="Staff member books leave and sees it approved\nManager approves or declines a request\n"
                      "HR exports the month's leave for payroll"),
        Q("sign_in", "How will people sign in?", "multi", "Decides the sign-in requirements in the plan: password "
          "storage, lockout and sessions.", (("none", "No sign-in (public pages only)"), ("password", "Email and "
          "password"), ("sso", "Company single sign-on (Microsoft Entra ID, Google Workspace)"), ("social", "Social "
          "login (Google, Apple, Facebook)"), ("otp", "One-time code or magic link"), ("api_key", "API keys (other "
          "systems)")), need=ESSENTIAL),
        Q("roles", "Types of user and what each can do", "long", "One line per type of user: who they are, then what "
          "they can see and do. For example \"Developer: upload code and see the reviews of their own projects\" and "
          "\"Admin: add and remove users, change settings\". If everyone can do the same, write one line for them "
          "and one for whoever manages users. These become the access rules every page and action checks.",
          need=ESSENTIAL, when="accounts", placeholder="Staff: book leave, see their own requests\n"
          "Manager: approve or decline their team's requests\nAdmin: add and remove users, change settings"),
        Q("mfa_admin", "Will admins and staff need a second factor (MFA) to sign in?", "yesno", "Admin accounts are "
          "the most valuable to an attacker; MFA on them is a baseline control (ISO/IEC 27001 A.8.5).",
          need=ESSENTIAL, when="staff_accounts"),
        Q("regions", "Where are its users?", "multi", "EU users bring the GDPR into privacy and data-transfer checks.",
          (("ZA", "South Africa"), ("AFRICA", "Other African countries"), ("EU", "European Union / EEA"),
           ("UK", "United Kingdom"), ("US", "United States"), ("OTHER", "Elsewhere")), essential_when="personal"),
    )),
    Section("scope", "3. Features and priorities", "Keep the first release small. Must-haves are what it cannot go "
            "live without; everything else is contingency if time runs short.", (
        Q("mvp_features", "Must-have features for the first release", "long", "One per line. Add a size at the end for "
          f"a better timeline: {SIZES}. Each becomes a build item in the plan, with its own tests; unsized features "
          "are counted as (M).", need=ESSENTIAL,
          placeholder="Book leave and see the balance (M)\nManager approves or declines (S)\nSign in with the "
                      "company account (M)\nMonthly export for payroll (L)"),
        Q("should_features", "Should-have features", "long", "Important, but the first release can go live without "
          f"them. One per line, with a size: {SIZES}. They are the first to move if the date is at risk."),
        Q("later_features", "Later: nice to have, or for later releases", "long", "One per line, with a size if you "
          "know it. Listed in the plan so they are neither forgotten nor squeezed into the first release."),
        Q("capabilities", "Will it do any of these?", "multi", "Each one adds specific requirements to the plan, for "
          "example that nobody may approve their own request.",
          (("uploads", "Accept file uploads"), ("exports", "Export or download data (CSV, PDF, reports)"),
           ("bulk", "Bulk actions (change or delete many records at once)"), ("approvals", "Approvals or sign-offs"),
           ("payments", "Take payments"), ("messages", "Send email, SMS or notifications"), ("api", "Offer an API to "
           "other systems"), ("jobs", "Run scheduled or background jobs"), ("repos", "Connect to code repositories "
           "(GitHub, Bitbucket)"), NONE)),
    )),
    Section("delivery", "4. Team, timeline and budget", "The timeline in the plan is worked out from these answers: "
            "the feature sizes, the people and their hours, the start date and the target.", (
        Q("team", "Who will build it, their role and hours a week", "long", "One person per line as \"Name: role: "
          "hours a week\". The hours that go to building set the pace of the timeline. AI coding assistants can be "
          "listed; they are noted but not counted as people.", need=ESSENTIAL,
          placeholder="Shaun: product owner and developer: 20\nThandi: developer: 40\nClaude (Anthropic): AI "
                      "coding assistant"),
        Q("start_date", "When can building start?", "text", "A date (YYYY-MM-DD). Without one the plan starts next "
          "Monday.", placeholder="YYYY-MM-DD, for example 2027-01-11"),
        Q("target_date", "When must the first release be live?", "text", "A date (YYYY-MM-DD) or a month (YYYY-MM). "
          "The plan checks whether the must-haves fit.", need=ESSENTIAL,
          placeholder="YYYY-MM-DD, for example 2027-05-01"),
        Q("deadline", "How fixed is that date?", "choice", "", (("hard", "Fixed: a contract, a regulation or an event "
          "depends on it"), ("soft", "A target: it can move if there is a good reason"))),
        Q("tradeoff", "If something has to give, what gives first?", "choice", "Agreeing this now turns a late "
          "project into a decision instead of a crisis. Quality and security are never the thing that gives.",
          (("scope", "Scope: drop lower-priority features to keep the date"), ("date", "The date: move it to keep "
           "the features"), ("budget", "Budget: add people or money to keep both"))),
        Q("budget", "Budget", "text", "Money or effort available, if there is a limit.", need=OPTIONAL,
          placeholder="R250 000, or 600 developer hours"),
        Q("dependencies", "What does it depend on that the team does not control?", "long", "Other teams, approvals, "
          "access to systems or data, vendor accounts, a client's decisions. Each becomes a tracked item with an "
          "owner in the plan.", placeholder="Access to the HR system's API (IT department)\nSign-off of the "
          "design by the client"),
        Q("risks", "What could go wrong? What keeps you up at night?", "long", "One per line. They go into the risk "
          "register with what will be done about each.", placeholder="The HR system's API may not give us "
          "leave balances\nOnly one developer knows the old system"),
    )),
    Section("tech", "5. Technology and hosting", "Decided early, because they set who patches, backs up and monitors "
            "the system, and whether data leaves South Africa. Leave a question open if it is not decided: the plan "
            "recommends one.", (
        Q("stack", "Planned languages and frameworks", "text", "Checked against the approved stack (current, "
          "supported Node.js and Python versions). Leave it empty for a recommendation.",
          placeholder="Python + FastAPI, React + TypeScript, PostgreSQL"),
        Q("data_store", "Where will it keep its data?", "choice", "", (("relational", "A relational database "
          "(PostgreSQL, MySQL, SQL Server)"), ("document", "A document database (MongoDB, Firestore)"), ("files",
          "Files or object storage only"), ("none", "It keeps no data of its own"), ("undecided", "Not decided "
          "yet"))),
        Q("hosting", "Where will it run?", "choice", "Decides who handles backups, patching and monitoring.",
          (("tforge", "TForge's own servers"), ("cloud", "Public cloud (AWS, Azure, Google Cloud)"), ("client", "The "
           "client's infrastructure"), ("devices", "On users' own devices (app or desktop install)"),
           ("undecided", "Not decided yet")), need=ESSENTIAL),
        Q("hosting_region", "In which country will the data be stored?", "choice", "Outside South Africa, POPIA s72 "
          "needs a lawful basis before personal information is sent there.",
          (("ZA", "South Africa"), ("EU", "European Union"), ("US", "United States"), ("OTHER", "Elsewhere"),
           ("undecided", "Not decided yet")), essential_when="personal"),
        Q("transfer_basis", "What allows personal information to go outside South Africa?", "choice", "POPIA s72 lists "
          "the grounds for a cross-border transfer.", (("adequate", "The country has adequate protection law (for "
           "example the EU)"), ("agreement", "A binding agreement with the recipient"), ("consent", "The person's "
           "consent"), ("contract", "Needed for a contract with the person"), ("unsure", "Not sure yet")),
          need=ESSENTIAL, when="abroad"),
        Q("repository", "Where will the code live?", "choice", "The Code Reviewer reviews every change from there.",
          (("bitbucket", "Bitbucket"), ("github", "GitHub"), ("other", "Elsewhere"), ("undecided", "Not decided "
           "yet"))),
    )),
    Section("engineering", "6. How it will be built", "The ways of working the team agrees before the first line of "
            "code. The plan recommends an answer for anything left open.", (
        Q("methodology", "How will the work be organised?", "choice", "", (("scrum", "Sprints: fixed periods with "
          "planning at the start and a review at the end (Scrum)"), ("kanban", "Continuous flow: work is pulled "
          "one item at a time, no fixed periods (Kanban)"), ("cycles", "Longer fixed cycles of several weeks with "
          "variable scope (Shape Up)"), ("undecided", "Not decided yet"))),
        Q("sprint_length", "How long is a sprint?", "choice", "", (("1", "1 week"), ("2", "2 weeks"), ("3", "3 weeks"),
          ("4", "4 weeks")), when="sprints"),
        Q("code_review", "Who checks a change before it is merged?", "choice", "A second pair of eyes catches what "
          "tests miss and spreads knowledge of the code.", (("every_change", "Another person reviews every change, "
          "and the Code Reviewer runs on it"), ("tool_only", "Only the Code Reviewer and the tests (one developer)"),
          ("large_only", "Only larger changes are reviewed"))),
        Q("branching", "How will changes reach the main branch?", "choice", "Small changes merged often are delivered "
          "faster and break less (DORA research on trunk-based development).",
          (("trunk", "Short-lived branches, merged at least daily (trunk-based)"), ("feature", "A branch and pull "
           "request per feature (GitHub flow)"), ("gitflow", "Develop and release branches (GitFlow)"),
           ("undecided", "Not decided yet"))),
        Q("testing", "Which tests will be written?", "multi", "", (("unit", "Unit tests for the logic"),
          ("integration", "Integration tests with the database and outside services"), ("e2e", "End-to-end tests of "
          "the main journeys"), ("performance", "Load and performance tests"), ("manual", "Manual testing only"))),
        Q("releases", "How often will it be released?", "choice", "", (("continuous", "Continuously: every change that "
          "passes the checks goes live"), ("sprint", "At the end of every sprint or cycle"), ("monthly", "About "
          "monthly"), ("milestones", "Only at big milestones"))),
    )),
    Section("data", "7. Information it holds", "What information it keeps decides the privacy duties. The POPIA "
            "questions appear only when it holds information about people.", (
        Q("data_kinds", "What information will it hold?", "multi", "Special information (POPIA s26) and children's "
          "information (s34) may only be processed on specific grounds; card payments bring PCI DSS.",
          (("none", "No information about people"), ("confidential", "Company confidential information or "
           "intellectual property (source code, designs, prices, contracts)"), ("contact", "Names and contact "
           "details"), ("id_numbers", "ID or passport numbers"), ("financial", "Financial (bank details, salaries, "
           "credit, income)"), ("cards", "Card payments"), ("health", "Health or medical"), ("special", "Other "
           "special information (religion, race, biometrics, criminal record, sex life, political or union "
           "membership)"), ("children", "Children's information"), ("location", "Location tracking"),
           ("hr", "Employee or HR records")), need=ESSENTIAL),
        Q("data_purpose", "Why does it need this information about people?", "long", "POPIA s13: information may only "
          "be collected for a specific, defined purpose; anything the purpose does not need should not be "
          "collected (s10).", need=ESSENTIAL, when="personal"),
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
          when="personal", placeholder="Leave records: 3 years after the employee leaves, then deleted by a "
          "monthly job"),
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
        Q("marketing_consent", "How is marketing consent recorded, and how do people opt out?", "long", "POPIA s69: "
          "consent must be recorded so it can be shown later.", need=ESSENTIAL, when="marketing"),
        Q("automated_decisions", "Will it decide about people automatically (approve, decline, score, rank) with no "
          "person deciding?", "yesno", "POPIA s71: nobody may be subject to a decision with legal or similar effect "
          "based only on automated processing, except with safeguards.", need=ESSENTIAL, when="personal"),
        Q("decision_safeguards", "How can people challenge an automated decision, and who reviews it?", "long",
          "POPIA s71(3): the person must be able to make representations, and be given enough information about "
          "the logic to do so.", need=ESSENTIAL, when="automated"),
    )),
    Section("ai", "8. AI", "AI features are planned with their own controls: what the AI may do, how its accuracy is "
            "measured and who checks it. The EU AI Act questions appear only when the AI decides about or analyses "
            "people.", (
        Q("uses_ai", "Will it use AI (for example a language model)?", "yesno", "If the code later talks to an AI "
          "provider without this, every review reports undeclared AI use.", need=ESSENTIAL),
        Q("ai_purpose", "What will the AI do, and what will it not be allowed to do?", "long", "Its intended use and "
          "limits (ISO/IEC 42005). The plan's AI controls and accuracy tests follow from this.", need=ESSENTIAL,
          when="ai"),
        Q("ai_providers", "AI providers", "text", "Becomes the approved providers list: any other provider found in "
          "the code is a HIGH finding.", need=ESSENTIAL, when="ai", placeholder="Anthropic"),
        Q("ai_models", "AI models", "text", "Becomes the approved models list: any other model named in the code is "
          "a HIGH finding. Leave it empty to allow any model of the approved providers.", when="ai",
          placeholder="claude-opus-5-5"),
        Q("ai_personal", "Will information about people, or confidential company information, be sent to the AI?",
          "yesno", "The provider then processes it for you (POPIA s21) and, if abroad, it is a cross-border transfer "
          "(s72). Confidential information must be masked or minimised first.", need=ESSENTIAL, when="ai"),
        Q("ai_acts", "Can the AI act on its own (change records, send messages, change code, spend money), not only "
          "suggest?", "yesno", "An AI that acts needs limits and approvals (OWASP Top 10 for LLM applications: "
          "excessive agency).", need=ESSENTIAL, when="ai"),
        Q("ai_human_review", "Will a person check AI output before it is acted on?", "yesno", "Human oversight "
          "(EU AI Act Art 14, ISO/IEC 42001).", need=ESSENTIAL, when="ai"),
        Q("ai_disclosure", "Will users be told when they deal with AI, and AI-made content be labelled?", "yesno",
          "Transparency (EU AI Act Art 50).", need=ESSENTIAL, when="ai"),
        Q("ai_about_people", "Will the AI make or influence decisions about people, or analyse people (their faces, "
          "voices, emotions or behaviour)?", "yesno", "For example hiring, credit, insurance, grading or access to "
          "services. If yes, the EU AI Act's high-risk and prohibited uses are checked.", need=ESSENTIAL, when="ai"),
        Q("ai_high_risk", "Will the AI be used for any of these?", "multi", "The high-risk uses in Annex III of the "
          "EU AI Act. They need an AI impact assessment and strict controls.",
          (("employment", "Hiring, promotion, firing or monitoring workers"), ("credit", "Credit scoring, or "
           "insurance pricing and eligibility"), ("services", "Access to public services, benefits or essential "
           "services"), ("education", "Education: admissions, grading, exam monitoring"), ("biometrics", "Identifying "
           "people by face, voice or other biometrics"), ("justice", "Law enforcement, migration or courts"),
           ("infrastructure", "Safety of critical infrastructure (power, water, traffic)"), NONE),
          need=ESSENTIAL, when="ai_people"),
        Q("ai_prohibited", "Will it do any of these?", "multi", "Prohibited AI practices under Article 5 of the EU AI "
          "Act. Any of them stops the project.",
          (("social_scoring", "Score people's behaviour or traits to treat them worse in unrelated situations"),
           ("manipulation", "Manipulate people, or exploit their age, disability or money problems, to change "
            "their behaviour harmfully"), ("emotion_work", "Recognise the emotions of employees or students"),
           ("face_scraping", "Build face-recognition databases from scraped images"), ("crime_prediction", "Predict "
            "crimes from personality or profiling alone"), ("biometric_categorisation", "Infer race, religion, "
            "politics or sexual orientation from biometric data"), NONE), need=ESSENTIAL, when="ai_people"),
    )),
    Section("connections", "9. Outside services and other systems", "Every outside service is a company that sees "
            "the data; every connection is a way in, and a dependency for the timeline.", (
        Q("services", "Outside services it will send data to", "long", "One per line as \"purpose: company\", or "
          "\"none\". The companies become the approved services: any other service found in the code is a HIGH "
          "finding.", need=ESSENTIAL, placeholder="Email: Postmark\nAI: Anthropic\nError tracking: Sentry"),
        Q("systems", "Other systems it connects to", "long", "Internal or client systems it reads from or writes to, "
          "and code hosts such as GitHub or Bitbucket. Each connection is an entry point in the threat model."),
    )),
    Section("quality", "10. Quality targets", "Agreed targets are what testing before launch checks against "
            "(ISO/IEC 25010). Leave any open for the plan's suggestion for this kind of project.", (
        Q("availability", "How available must it be?", "choice", "", (("office", "Office hours only"), ("p99", "99% "
          "(about 7 hours down a month)"), ("p999", "99.9% (about 45 minutes down a month)"), ("higher", "More than "
          "99.9%"))),
        Q("rto", "If it breaks, how long may it be down?", "choice", "", (("hour", "Less than an hour"), ("day", "The "
          "same working day"), ("next", "The next working day"), ("days", "Several days"))),
        Q("rpo", "How much recent data could you afford to lose?", "choice", "Decides how often backups run.",
          (("none", "None"), ("hour", "Up to an hour"), ("day", "Up to a day"), ("more", "More than a day"))),
        Q("performance", "Speed expectations", "text", "", need=OPTIONAL,
          placeholder="Pages load within 2 seconds with 200 people using it at once"),
        Q("accessibility", "Must it meet accessibility standards (WCAG 2.2 AA)?", "yesno", "Expected for public "
          "systems and by many clients; checked before launch."),
        Q("languages", "Languages the interface needs", "text", "", need=OPTIONAL, placeholder="English, isiZulu"),
    )),
    Section("obligations", "11. Rules and obligations", "Industries with their own laws and regulators need a "
            "compliance check before design.", (
        Q("sector", "Does it fall in any of these areas?", "multi", "Each brings its own laws and regulators; the plan "
          "adds a compliance check for each.", (("credit", "Lending or credit"), ("insurance", "Insurance or "
           "financial advice"), ("health", "Health"), ("payments", "Payments"), ("public", "Government or the public "
           "sector"), ("education", "Education"), NONE)),
        Q("client_requirements", "Client or contract requirements", "long", "Standards or tests a client or contract "
          "requires.", need=OPTIONAL, placeholder="ISO 27001 alignment and a yearly penetration test"),
    )),
    Section("operations", "12. Running it after launch", "Who keeps it running once the project team has moved on.", (
        Q("support_owner", "Who supports it after launch?", "text", "Somebody must own fixes, updates and user "
          "questions once it is live."),
        Q("backups", "Backups", "choice", "A backup only counts once a restore has been tested (in the plan before "
          "launch).", (("host", "Handled by the hosting provider"), ("own", "Our own backup process"),
           ("na", "Not needed (it keeps no data)"), ("undecided", "Not decided yet"))),
        Q("incident_contact", "Who is called when something goes wrong or information leaks?", "text", "POPIA s22: "
          "the Information Regulator and the people affected must be told about a breach as soon as reasonably "
          "possible. Somebody must own that."),
    )),
)

WHEN = {  # why a question that is only asked in some projects is asked in this one
    "accounts": "people sign in",
    "staff_accounts": "admins or staff sign in",
    "personal": "it holds information about people",
    "special": "it holds health or other special information",
    "children": "children use it or it holds children's information",
    "marketing": "it sends direct marketing",
    "automated": "it decides about people automatically",
    "ai": "it uses AI",
    "ai_people": "the AI decides about or analyses people",
    "abroad": "personal information is stored or sent outside South Africa",
    "sprints": "the work is organised in sprints",
}
QUESTIONS: dict[str, Q] = {q.key: q for s in SECTIONS for q in s.questions}
SECTION_OF: dict[str, Section] = {q.key: s for s in SECTIONS for q in s.questions}
MAX_TEXT, MAX_LONG = 300, 4000


# --- reading answers -----------------------------------------------------------------------------------------

def _getlist(form, key: str) -> list:
    if hasattr(form, "getlist"):
        return list(form.getlist(key))
    v = form.get(key)
    return v if isinstance(v, list) else ([v] if v else [])


def from_form(form, previous: dict | None = None) -> dict:
    """The brief from a submitted form. Unknown options are dropped; text is trimmed to a sane length.

    The page only shows the questions that apply, and lists them in "_q". A question that was not shown keeps its
    earlier answer, so answering "no" to AI and then "yes" again does not lose the AI answers."""
    shown = set(_getlist(form, "_q"))
    out: dict = {}
    for q in QUESTIONS.values():
        if shown and q.key not in shown:
            prev = (previous or {}).get(q.key)
            out[q.key] = prev if prev is not None else ([] if q.kind == "multi" else "")
            continue
        if q.kind == "multi":
            allowed = {v for v, _ in q.options}
            out[q.key] = [v for v in dict.fromkeys(str(x) for x in _getlist(form, q.key)) if v in allowed]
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


def normalise(b: dict) -> dict:
    """The brief with every question present and of the right type. A brief saved by an older version, or a file
    edited by hand, can have keys that no longer exist or values of another type; they never break the page."""
    b = b if isinstance(b, dict) else {}
    out = {}
    for q in QUESTIONS.values():
        v = b.get(q.key)
        if q.kind == "multi":
            out[q.key] = [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
        else:
            out[q.key] = v if isinstance(v, str) else ""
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


NOT_AN_ANSWER = re.compile(r"(?i)\bdon'?t (understand|know)|\bnot sure\b|\bno idea\b|\?\s*$")
PEOPLE_KINDS = {"contact", "id_numbers", "financial", "cards", "health", "special", "children", "location", "hr"}


def _conditions(b: dict) -> dict[str, bool]:
    kinds = _set(b, "data_kinds")
    personal = bool(kinds & PEOPLE_KINDS)
    children = "children" in kinds or "children" in _set(b, "user_groups")
    signin = _set(b, "sign_in")
    ai = _yes(b, "uses_ai")
    abroad = personal and (b.get("hosting_region") in ("EU", "US", "OTHER") or (ai and _yes(b, "ai_personal")))
    return {"": True, "personal": personal, "ai": ai, "special": bool(kinds & {"health", "special"}),
            "children": personal and children, "marketing": personal and _yes(b, "marketing"),
            "automated": personal and _yes(b, "automated_decisions"), "abroad": abroad,
            # Not answered yet counts as "people sign in": the stricter reading.
            "accounts": not signin or bool(signin - {"none"}),
            "staff_accounts": not signin or bool(signin - {"none", "api_key"}),
            "ai_people": ai and (_yes(b, "ai_about_people") or bool(_set(b, "ai_high_risk") - {"none"})
                                 or bool(_set(b, "ai_prohibited") - {"none"})),
            "sprints": b.get("methodology") == "scrum"}


def applies(q: Q, b: dict, cond: dict | None = None) -> bool:
    return (cond or _conditions(b))[q.when]


def need_of(q: Q, b: dict, cond: dict | None = None) -> str:
    """How much a question is needed in this project: some are essential only in some projects."""
    cond = cond or _conditions(b)
    return ESSENTIAL if q.need == ESSENTIAL or (q.essential_when and cond[q.essential_when]) else q.need


def progress(b: dict) -> dict:
    """How complete the brief is: essential questions answered, overall and per section."""
    b = normalise(b)
    cond = _conditions(b)
    per = {}
    for s in SECTIONS:
        need = [q for q in s.questions if applies(q, b, cond) and need_of(q, b, cond) == ESSENTIAL]
        per[s.key] = (sum(answered(b, q.key) for q in need), len(need))
    done, total = sum(d for d, _ in per.values()), sum(t for _, t in per.values())
    return {"done": done, "total": total, "sections": per, "complete": done == total}


# --- sizes, the team and the timeline ------------------------------------------------------------------------

SIZE_DAYS = {"XS": 1, "S": 3, "M": 5, "L": 12, "XL": 25}   # ideal developer-days per T-shirt size
DEFAULT_SIZE = "M"
FOCUS = 0.7            # share of building hours that turns into finished work before a team has a measured velocity
CONTINGENCY = 0.2      # buffer on design, foundation, build and hardening
HOURS_FULL_TIME = 40
_SIZE_RE = re.compile(r"\s*[(\[]\s*(XS|S|M|L|XL)\s*[)\]]\s*\.?$", re.I)
_AI_MEMBER = re.compile(r"(?i)\b(claude|anthropic|copilot|chatgpt|openai|gpt|gemini|cursor|codex|llm|ai (coding )?"
                        r"assistant|ai agent)\b")
_BUILDER = re.compile(r"(?i)develop|engineer|programm|coder|full.?stack|back.?end|front.?end|devops|architect|"
                      r"tech(nical)? lead|data scientist|build")
_NON_BUILDER = re.compile(r"(?i)owner|manager|sponsor|stakeholder|analyst|designer|tester|\bqa\b|scrum master|"
                          r"business|lead\b|director|ceo|cto|advisor|reviewer")


def features(text: str) -> list[tuple[str, str]]:
    """Feature lines as (name, size); a feature without a size is counted as the default size."""
    out = []
    for ln in _lines(text):
        m = _SIZE_RE.search(ln)
        out.append((ln[:m.start()].strip() or ln, m.group(1).upper()) if m else (ln, ""))
    return out


def effort(fs: list[tuple[str, str]]) -> int:
    return sum(SIZE_DAYS[s or DEFAULT_SIZE] for _, s in fs)


def team(text: str) -> list[dict]:
    """People from "Name: role: hours a week" lines. A line with no colon may list several names."""
    out: list[dict] = []
    for ln in _lines(text):
        ln = re.sub(r"\s+[-\u2013\u2014|]\s+", ": ", ln)        # "Name - role - hours" works too
        if ":" in ln:
            name, _, rest = ln.partition(":")
            entries = [(name, rest)]
        else:
            entries = [(n, "") for n in re.split(r",|&|\band\b|\+", ln) if n.strip()]
        for name, rest in entries:
            rest = rest.strip()
            hours = None
            low = rest.lower()
            m = re.search(r"(\d+(?:[.,]\d+)?)\s*(h|hrs?|hours?)?\b[^:\d]*$", rest)
            if m and (m.group(2) or re.fullmatch(r"\d+(?:[.,]\d+)?", rest.rsplit(":", 1)[-1].strip())):
                hours = float(m.group(1).replace(",", "."))
                rest = rest[:m.start()].rstrip(" :,;-")
            elif "full" in low and "time" in low:
                hours = float(HOURS_FULL_TIME)
            elif ("part" in low and "time" in low) or "half" in low:
                hours = HOURS_FULL_TIME / 2
            role = rest.strip(" :,;-")
            ai = bool(_AI_MEMBER.search(name) or _AI_MEMBER.search(role))
            builds = not ai and (bool(_BUILDER.search(role)) or not role or not _NON_BUILDER.search(role))
            out.append({"name": name.strip()[:60], "role": role[:80], "hours": None if hours is None else
                        max(0.0, min(hours, 60.0)), "ai": ai, "builds": builds})
    return out


def _date(text: str, end: bool = False) -> date | None:
    text = (text or "").strip()
    try:
        m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", text)
        if m:
            return date(*map(int, m.groups()))
        m = re.fullmatch(r"(\d{4})-(\d{2})", text)
        if m:
            y, mo = map(int, m.groups())
            first = date(y, mo, 1)
            return (date(y + mo // 12, mo % 12 + 1, 1) - timedelta(days=1)) if end else first
    except ValueError:
        return None
    return None


def _weeks(n: int) -> str:
    return f"{n} week" + ("" if n == 1 else "s")


def timeline(b: dict, today: date) -> dict:
    """The dated plan, worked out from the feature sizes and the team's hours. Same answers and day, same plan."""
    b = normalise(b)
    cond = _conditions(b)
    must, should, later = (features(b.get(k, "")) for k in ("mvp_features", "should_features", "later_features"))
    members = team(b.get("team", ""))
    builders = [m for m in members if m["builds"]]
    hours_known = all(m["hours"] is not None for m in builders)
    weekly_hours = sum(HOURS_FULL_TIME if m["hours"] is None else m["hours"] for m in builders) if builders \
        else HOURS_FULL_TIME
    capacity = weekly_hours / 8 * FOCUS          # finished developer-days a week
    must_days, should_days, later_days = effort(must), effort(should), effort(later)
    ptype = b.get("project_type", "")
    regulated = (cond["special"] or cond["children"] or cond["abroad"] or cond["ai_people"]
                 or bool(_set(b, "sector") - {"none"}))
    start = _date(b.get("start_date", "")) or today + timedelta(days=(7 - today.weekday()) % 7)
    # Sprints unless the team chose continuous flow or cycles; then the work is laid out week by week.
    uses_sprints = b.get("methodology") in ("scrum", "undecided", "")
    sprint = (int(b["sprint_length"]) if b.get("sprint_length") in ("1", "2", "3", "4") and
              b.get("methodology") == "scrum" else 2) if uses_sprints else 1

    agree = 2 if regulated else 1
    design = 2 if ptype in ("platform", "mobile", "ai_agent") or must_days > 60 else 1
    foundation = 2 if ptype in ("platform", "mobile") else 1
    build = max(1, math.ceil(must_days / capacity)) if must else 0
    if build and uses_sprints:
        build = math.ceil(build / sprint) * sprint
    harden = max(1, math.ceil(build * 0.25))
    buffer = max(1, math.ceil(CONTINGENCY * (design + foundation + build + harden)))
    launch_weeks = 2 if ptype == "mobile" else 1     # app-store review takes days

    rows: list[dict] = []
    cursor = start

    def add(name: str, weeks: int, done: str) -> None:
        nonlocal cursor
        end = cursor + timedelta(weeks=weeks) - timedelta(days=3)          # a Friday when the start is a Monday
        rows.append({"phase": name, "weeks": weeks, "start": cursor, "end": end, "done": done})
        cursor = cursor + timedelta(weeks=weeks)

    add("0. Agree the brief", agree, "The business owner signs off the brief; every \"settle before design\" item "
        "is resolved" + ("; the compliance checks are done" if regulated else "") + ".")
    add("1. Design", design, "Architecture, data model, threat model and access rules agreed; the first sprint's "
        "work is ready.")
    add("2. Foundation", foundation, "Repository, CI pipeline with the Code Reviewer, test and production "
        "environments and sign-in work end to end with an empty app.")
    add("3. Build the must-haves", build or 1, "Every must-have feature is done (Definition of Done) and shown to the "
        "business owner." if must else "Must-have features are not listed yet: the length of this phase is a "
        "placeholder.")
    add("4. Harden and verify", harden, "Security, load and acceptance tests pass; a backup restore is tested; the "
        "final review is Ready to release.")
    add("Contingency", buffer, f"Time for the unexpected ({int(CONTINGENCY * 100)}% of phases 1 to 4). Unused, it "
        "goes to should-have features.")
    add("5. Launch", launch_weeks, "Live, with monitoring, support and a rollback plan." +
        (" Includes app-store review." if ptype == "mobile" else ""))
    launch = rows[-1]["end"]
    add("6. Settle in", 2, "Close support for the first weeks; issues fixed; goals start being measured.")

    sprints = []
    if must:
        per_sprint = capacity * sprint
        queue = [[n, SIZE_DAYS[s or DEFAULT_SIZE]] for n, s in must]
        s_start = rows[3]["start"]
        i = 0
        while queue and i < 52:
            room, work = per_sprint, []
            while queue and room > 0.01:
                name, left = queue[0]
                take = min(left, room)
                queue[0][1] -= take
                room -= take
                if queue[0][1] <= 0.01:
                    work.append(name)
                    queue.pop(0)
                else:
                    work.append(f"{name} (continues)")
            i += 1
            sprints.append({"n": i, "start": s_start, "end": s_start + timedelta(weeks=sprint) - timedelta(days=3),
                            "work": work})
            s_start += timedelta(weeks=sprint)

    target = _date(b.get("target_date", ""), end=True)
    fit = {}
    if target and must and launch > target:
        fixed = agree + design + foundation + launch_weeks
        weeks_to_target = (target - start).days // 7 + 1
        best = 0
        for bw in range(1, 260):
            hw = max(1, math.ceil(bw * 0.25))
            if fixed + bw + hw + max(1, math.ceil(CONTINGENCY * (design + foundation + bw + hw))) <= weeks_to_target:
                best = bw
        if best:
            need_capacity = must_days / best
            fit = {"build_weeks": best, "extra_hours": math.ceil((need_capacity - capacity) / FOCUS * 8),
                   "excess_days": max(0, math.ceil(must_days - capacity * best))}
        else:
            fit = {"build_weeks": 0}
    late_weeks = math.ceil((launch - target).days / 7) if target and launch > target else 0
    return {"rows": rows, "launch": launch, "target": target, "late_weeks": late_weeks, "fit": fit, "start": start,
            "must": must, "should": should, "later": later, "must_days": must_days, "should_days": should_days,
            "later_days": later_days, "unsized": sum(1 for _, s in must if not s), "members": members,
            "builders": builders, "hours_known": hours_known, "weekly_hours": weekly_hours, "capacity": capacity,
            "sprints": sprints, "sprint_weeks": sprint, "uses_sprints": uses_sprints, "build_weeks": build,
            "should_weeks": math.ceil(should_days / capacity) if should else 0,
            "later_weeks": math.ceil(later_days / capacity) if later else 0}


# --- advice --------------------------------------------------------------------------------------------------

def _item(level: str, key: str, text: str, why: str = "") -> dict:
    s = SECTION_OF.get(key)
    return {"level": level, "key": key, "section": s.title if s else "", "anchor": s.key if s else "", "text": text,
            "why": why}


def _words(text: str) -> int:
    return len(re.findall(r"\w+", text or ""))


def _label(key: str, value: str) -> str:
    return dict(QUESTIONS[key].options).get(value, value)


def advice(b: dict, today: date | None = None) -> list[dict]:
    """What is missing, thin or contradictory, and what needs a decision before design. Same answers, same advice."""
    today = today or timefmt.now().date()
    b = normalise(b)
    cond = _conditions(b)
    out: list[dict] = []
    kinds, groups, caps = _set(b, "data_kinds"), _set(b, "user_groups"), _set(b, "capabilities")
    personal, ai = cond["personal"], cond["ai"]

    # 1. Unanswered questions that apply to this project.
    for q in QUESTIONS.values():
        if not applies(q, b, cond) or answered(b, q.key):
            continue
        need = need_of(q, b, cond)
        if need == ESSENTIAL:
            out.append(_item("must", q.key, f"Not answered: {q.label}", q.help))
        elif need == RECOMMENDED:
            out.append(_item("should", q.key, f"Not answered: {q.label}", q.help))

    # 2. Answers that contradict each other.
    for key in ("capabilities", "ai_high_risk", "ai_prohibited", "sector"):
        if "none" in _set(b, key) and len(_set(b, key)) > 1:
            out.append(_item("must", key, f"\"{QUESTIONS[key].label}\" has \"None of these\" ticked together with "
                             "other answers. Untick one of them."))
    if "none" in kinds and kinds & PEOPLE_KINDS:
        out.append(_item("must", "data_kinds", "\"No information about people\" is ticked together with kinds of "
                         "information about people. Untick one of them."))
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
    if b.get("project_type") == "ai_agent" and b.get("uses_ai") == "no":
        out.append(_item("must", "uses_ai", "It is an AI assistant or agent, but it is marked as not using AI. "
                         "Correct one of them."))
    if personal and _set(b, "sign_in") == {"none"}:
        out.append(_item("must", "sign_in", "It holds information about people but nobody signs in, so anyone could "
                         "reach it. Choose a sign-in method, or confirm the information shown is public.",
                         "POPIA s19: appropriate measures must prevent unauthorised access."))
    if "payments" in caps and "cards" not in kinds:
        out.append(_item("should", "data_kinds", "It takes payments, but card payments are not ticked under the "
                         "information it holds. Tick it if customers pay by card.", "Card payments bring PCI DSS."))
    if (caps & {"payments", "messages"}) and (b.get("services", "").strip().lower() in ("none", "n/a", "-")):
        out.append(_item("should", "services", "It takes payments or sends messages, but no outside service is "
                         "listed. Name the providers (each is checked in every review)."))
    if b.get("deadline") == "hard" and b.get("tradeoff") == "date":
        out.append(_item("must", "tradeoff", "The date is fixed, but moving the date is what gives first. Choose "
                         "scope or budget, or mark the date as a target."))
    if b.get("data_store") == "none" and personal:
        out.append(_item("should", "data_store", "It keeps no data of its own, but it holds information about "
                         "people. Say where that information is kept."))

    # 3. Answers too thin to plan from.
    if answered(b, "summary") and _words(b["summary"]) < 6:
        out.append(_item("should", "summary", "The one-line summary is very short. Say what it is and who it is for."))
    if answered(b, "problem") and _words(b["problem"]) < 15:
        out.append(_item("should", "problem", "The problem description is thin. Say who has the problem today, "
                         "what it costs them and how they cope now."))
    if answered(b, "goals") and not re.search(r"\d", b["goals"]):
        out.append(_item("should", "goals", "None of the goals has a number, so nobody can tell after launch whether "
                         "it worked. Give each goal a number and a date, for example \"a review finds 95% of the "
                         "planted flaws in the test projects by May\" or \"used for every pull request by June\"."))
    feats = features(b.get("mvp_features", ""))
    if len(feats) > 12:
        out.append(_item("consider", "mvp_features", f"The first release has {len(feats)} must-have features. "
                         "Large first releases are late more often: consider moving some to should-have."))
    elif len(feats) == 1 and len(feats[0][0]) > 200:
        out.append(_item("should", "mvp_features", "List the features one per line, so each becomes its own build "
                         "item with its own tests and its own size in the timeline."))
    if cond["accounts"] and answered(b, "roles"):
        unsure = [r for r in _lines(b["roles"]) if NOT_AN_ANSWER.search(r)]
        roles = [r for r in _lines(b["roles"]) if r not in unsure]
        if roles and not any(re.search(r"(?i)admin|manag|superuser|owner|settings|users", r) for r in roles):
            out.append(_item("should", "roles", "Nobody manages users or settings. Add a line for that person, for "
                             "example \"Admin: add and remove users, change settings\"; it is the most powerful "
                             "account, so the plan protects it most."))
        named_groups = groups - {"public"}
        if roles and len(roles) < len(named_groups):
            out.append(_item("should", "roles", f"There are {len(named_groups)} user groups with accounts but only "
                             f"{len(roles)} type(s) of user. Give each group a line saying what it can do."))
        if unsure:
            out.append(_item("should", "roles", "Write one line per kind of person who signs in and what they can do, "
                             "for example \"Developer: run reviews on their own projects and read the results\" and "
                             "\"Admin: add and remove users, change settings\"."))
    if personal and answered(b, "retention") and not re.search(
            r"(?i)\d|year|month|week|day|until|after|never", b["retention"]):
        out.append(_item("should", "retention", "The retention answer gives no period. Say how long each kind of "
                         "record is kept.", "POPIA s14."))
    for key in ("target_date", "start_date"):
        txt = (b.get(key) or "").strip()
        if txt and not _date(txt):
            out.append(_item("should", key, f"\"{txt}\" is not a date the plan can use. Write it as YYYY-MM-DD."))
    target, start = _date(b.get("target_date", ""), end=True), _date(b.get("start_date", ""))
    if target and target < today:
        out.append(_item("should", "target_date", f"The target date {b['target_date']} has already passed."))
    if target and start and start > target:
        out.append(_item("must", "start_date", "Building starts after the date the first release must be live."))

    # 4. The timeline: does the work fit the team and the date?
    t = timeline(b, today)
    if answered(b, "team") and not t["builders"]:
        out.append(_item("should", "team", "Nobody in the team builds it (every person listed is an owner, manager, "
                         "designer or AI assistant). Add the developers, or the timeline assumes one full-time "
                         "developer."))
    elif t["builders"] and not t["hours_known"]:
        out.append(_item("should", "team", "Add the hours a week each person spends building (\"Name: role: hours\"). "
                         "People without hours are counted as full-time, which may make the timeline too short."))
    if len(t["builders"]) == 1:
        out.append(_item("consider", "team", "One developer: if they are away, the work stops, and nobody else knows "
                         "the code. Keep the design notes and decisions written down, and have someone review risky "
                         "changes (security, money, data deletion) even when the Code Reviewer passes them."))
    if any(m["ai"] for m in t["members"]):
        out.append(_item("consider", "team", "AI coding assistants are not counted as people in the timeline. Their "
                         "code is reviewed and tested like anyone else's, and the Code Reviewer checks every change."))
    if t["must"] and t["unsized"]:
        out.append(_item("consider", "mvp_features", f"{t['unsized']} of {len(t['must'])} must-have features have no "
                         f"size and are counted as (M), about a week each. Add sizes ({SIZES}) for a better "
                         "timeline."))
    total = t["must_days"] + t["should_days"] + t["later_days"]
    if t["must"] and (t["should"] or t["later"]) and t["must_days"] > 0.6 * total:
        out.append(_item("consider", "should_features", f"Must-haves are {round(100 * t['must_days'] / total)}% of the "
                         "listed work. Keeping them to about 60% leaves the rest as room to absorb surprises "
                         "without missing the date (DSDM MoSCoW)."))
    if t["late_weeks"]:
        fit = t["fit"]
        trade = b.get("tradeoff", "")
        options = []
        if fit.get("build_weeks"):
            if trade in ("scope", ""):
                options.append(f"move about {fit['excess_days']} developer-days of must-haves to should-have")
            if trade in ("budget", ""):
                options.append(f"add about {fit['extra_hours']} developer hours a week")
        if trade in ("date", ""):
            options.append(f"move the target to {t['launch']:%Y-%m-%d}")
        if not fit.get("build_weeks"):
            options.insert(0, "the date leaves no time to build once design, setup, testing and launch are counted; "
                              "reduce the first release to its core or move the date")
        level = "must" if b.get("deadline") == "hard" else "should"
        out.append(_item(level, "target_date", f"The must-haves do not fit: the plan reaches launch on "
                         f"{t['launch']:%Y-%m-%d}, {_weeks(t['late_weeks'])} after the target "
                         f"{t['target']:%Y-%m-%d}. To fit: " + "; or ".join(options) + ".",
                         "Worked out from the feature sizes and the team's hours (see the plan's timeline)."))

    # 5. Ways of working.
    if b.get("code_review") == "large_only":
        out.append(_item("should", "code_review", "Only larger changes are reviewed. Small changes cause many "
                         "incidents too: review every change; small ones take minutes."))
    if b.get("code_review") == "every_change" and len(t["builders"]) == 1:
        out.append(_item("consider", "code_review", "Every change is reviewed by another person, but only one "
                         "developer is listed. Name who reviews."))
    tests = _set(b, "testing")
    if tests == {"manual"}:
        out.append(_item("should", "testing", "Manual testing only: every release then needs the same checks by "
                         "hand, and mistakes come back. Add automated unit tests and one end-to-end test per main "
                         "journey."))
    elif tests and "unit" not in tests:
        out.append(_item("should", "testing", "No unit tests: add them for the logic; they are the fastest and "
                         "cheapest tests."))
    if b.get("branching") == "gitflow" and b.get("releases") == "continuous":
        out.append(_item("consider", "branching", "GitFlow's release branches slow down continuous releases. Short-"
                         "lived branches merged daily fit continuous delivery better (DORA)."))
    if b.get("releases") == "milestones":
        out.append(_item("consider", "releases", "Releasing only at big milestones makes each release large and "
                         "risky. Smaller, frequent releases fail less often and are easier to undo (DORA)."))

    # 6. Decisions the law or the risk calls for before design.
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
                         "for actions that change records, code or money, and limit what it can reach.",
                         "OWASP Top 10 for LLM applications: excessive agency."))
    if ai and b.get("ai_disclosure") == "no":
        out.append(_item("should", "ai_disclosure", "Users will not be told when they deal with AI. Tell them, and "
                         "label AI-made content.", "EU AI Act Art 50."))
    if ai and _yes(b, "ai_personal"):
        out.append(_item("should", "ai_personal", "Information about people or confidential company information goes "
                         "to the AI provider. Send only what each task needs, mask names, secrets and identifying "
                         "details first, and have an agreement that the provider does not train on it.",
                         "POPIA s10 (minimality), s21 (operators) and s72 if the provider is abroad."))
    if ai and "confidential" in kinds and b.get("ai_personal") != "yes":
        out.append(_item("should", "ai_personal", "It holds confidential company information and uses AI. If any of "
                         "it is sent to the AI (code, documents, prices), answer yes above, so the plan adds masking "
                         "and the provider agreement."))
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
                         "and monitors the system, and the foundation phase of the plan."))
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
    if b.get("mfa_admin") == "no" and cond["staff_accounts"]:
        out.append(_item("should", "mfa_admin", "Admins and staff sign in without a second factor. Admin accounts are "
                         "the first target of attackers: require MFA for them.", "ISO/IEC 27001 A.8.5."))
    if personal and not answered(b, "incident_contact"):
        for it in out:
            if it["key"] == "incident_contact":
                it["level"] = "must"   # information about people: somebody must own breach notification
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
    """Names from a comma list. "All" or "any" is not a name: it leaves the list empty."""
    out: list[str] = []
    for part in re.split(r"[,;\n]", _no_notes(text)):
        n = _clean_name(part)
        if n and n.lower() not in ("none", "n/a", "all", "any", "all models", "any model") and n not in out:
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
        personal = bool(kinds & PEOPLE_KINDS) or "children" in groups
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


# The plan is built in brief_plan.py; it is part of the brief's interface.
from .brief_plan import _md, plan, to_markdown  # noqa: E402,F401
