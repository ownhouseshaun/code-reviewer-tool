"""Every requirement of ISO/IEC 42001:2023, ISO/IEC 27001:2022 and ISO 9001:2015, and how this review covers it.

Each clause and Annex A control is listed with one of three treatments:

- AUTOMATED: checked in the code by the named checks. Findings mapped to it appear in the report.
- EVIDENCE:  the review produces evidence for it (reports, traceability, known-issue tracking), but people
             own the process the standard requires.
- PEOPLE:    an organisational duty a code review cannot verify. Shown as a NOTIFICATION, never passed or failed.

Numbers and titles were taken from the official texts (first, third and fifth editions respectively). The
"how" wording is TForge's own. The ISO texts themselves are copyright and are not stored in this repository.
"""

from __future__ import annotations

from dataclasses import dataclass

AUTOMATED, EVIDENCE, PEOPLE = "automated", "evidence", "people"


@dataclass(frozen=True)
class Item:
    standard: str      # ISO42001 | ISO27001 | ISO9001
    id: str            # e.g. A.8.28 or 8.3.4
    title: str
    treatment: str
    how: str

    @property
    def code(self) -> str:
        return f"{self.standard}-{self.id}"


STANDARD_NAMES = {
    "ISO42001": "ISO/IEC 42001:2023 Artificial intelligence management system",
    "ISO27001": "ISO/IEC 27001:2022 Information security management systems",
    "ISO9001": "ISO 9001:2015 Quality management systems",
}

# Wording reused across many items.
_MS = "Management-system requirement: needs a documented process, records and management ownership."
_EV_REPORTS = "Each review report (with commit, rules version and date) is retained evidence; people own the process."
_PHYS = "Physical security: outside the scope of a code review."
_HR = "People and HR control: outside the scope of a code review."

# --- ISO/IEC 42001:2023 ------------------------------------------------------------------------------------
_42001 = [
    ("4.1", "Understanding the organization and its context", PEOPLE, _MS),
    ("4.2", "Understanding the needs and expectations of interested parties", PEOPLE, _MS),
    ("4.3", "Determining the scope of the AI management system", EVIDENCE,
     "The project profile records each project's AI use, providers and models; the AIMS scope itself is a management decision."),
    ("4.4", "AI management system", PEOPLE, _MS),
    ("5.1", "Leadership and commitment", PEOPLE, _MS),
    ("5.2", "AI policy", PEOPLE, "TForge's AI policy is being written; once in policies/tforge/ its rules are checked."),
    ("5.3", "Roles, responsibilities and authorities", EVIDENCE, "The profile names a project owner who signs off exceptions."),
    ("6.1.1", "Actions to address risks and opportunities: general", PEOPLE, _MS),
    ("6.1.2", "AI risk assessment", EVIDENCE, "AI-risk findings (prompt injection, unsafe output handling, unapproved providers) feed the assessment."),
    ("6.1.3", "AI risk treatment", EVIDENCE, "Known issues with owners and due dates record the treatment of each finding."),
    ("6.1.4", "AI system impact assessment", PEOPLE, "Needs a documented impact assessment per AI feature."),
    ("6.2", "AI objectives and planning to achieve them", PEOPLE, _MS),
    ("6.3", "Planning of changes", PEOPLE, _MS),
    ("7.1", "Resources", PEOPLE, _MS),
    ("7.2", "Competence", PEOPLE, _HR),
    ("7.3", "Awareness", PEOPLE, _HR),
    ("7.4", "Communication", PEOPLE, _MS),
    ("7.5", "Documented information", EVIDENCE, "Reports are documented information; the README/changelog checks cover project documentation."),
    ("8.1", "Operational planning and control", EVIDENCE, "The deploy gate stops releases that fail the review."),
    ("8.2", "AI risk assessment (operation)", EVIDENCE, "Every run re-assesses AI risks in the current code."),
    ("8.3", "AI risk treatment (operation)", EVIDENCE, "Known-issue tracking shows treatment progress run by run."),
    ("8.4", "AI system impact assessment (operation)", PEOPLE, "Impact assessments must be kept up to date by people."),
    ("9.1", "Monitoring, measurement, analysis and evaluation", EVIDENCE, "Nightly reviews measure findings over time."),
    ("9.2", "Internal audit", PEOPLE, _MS),
    ("9.3", "Management review", PEOPLE, _MS),
    ("10.1", "Continual improvement", EVIDENCE, "The 'worth improving' section lists improvements even when a review passes."),
    ("10.2", "Nonconformity and corrective action", EVIDENCE, "Findings are nonconformities; known issues record the corrective action, owner and due date."),
    ("A.2.2", "AI policy", PEOPLE, "Needs an approved AI policy (being written)."),
    ("A.2.3", "Alignment with other organizational policies", PEOPLE, _MS),
    ("A.2.4", "Review of the AI policy", PEOPLE, _MS),
    ("A.3.2", "AI roles and responsibilities", EVIDENCE, "Project owner recorded in the profile."),
    ("A.3.3", "Reporting of concerns", PEOPLE, "Needs a process for staff to report AI concerns."),
    ("A.4.2", "Resource documentation", EVIDENCE, "'Where data goes' lists the AI providers and services each project uses."),
    ("A.4.3", "Data resources", PEOPLE, "Datasets used by AI systems must be documented."),
    ("A.4.4", "Tooling resources", EVIDENCE, "AI SDKs and libraries are inventoried from the code and dependencies."),
    ("A.4.5", "System and computing resources", PEOPLE, _MS),
    ("A.4.6", "Human resources", PEOPLE, _HR),
    ("A.5.2", "AI system impact assessment process", PEOPLE, "Needs a documented impact assessment process."),
    ("A.5.3", "Documentation of AI system impact assessments", PEOPLE, "Impact assessments must be documented and retained."),
    ("A.5.4", "Assessing AI system impact on individuals or groups of individuals", PEOPLE,
     "People assess this; the profile's data and users fields show who is affected."),
    ("A.5.5", "Assessing societal impacts of AI systems", PEOPLE, _MS),
    ("A.6.1.2", "Objectives for responsible development of AI system", PEOPLE, _MS),
    ("A.6.1.3", "Processes for responsible AI system design and development", EVIDENCE,
     "This review is part of the development process: every change is checked before release."),
    ("A.6.2.2", "AI system requirements and specification", EVIDENCE,
     "New projects get a security requirements checklist from their profile."),
    ("A.6.2.3", "Documentation of AI system design", PEOPLE, "Design documentation is written by people."),
    ("A.6.2.4", "AI system verification and validation", AUTOMATED,
     "Automated tests check, AI refusal handling check, and this review's own AI evaluation."),
    ("A.6.2.5", "AI system deployment", EVIDENCE, "The deploy gate blocks releases that fail the review."),
    ("A.6.2.6", "AI system operation and monitoring", AUTOMATED,
     "Prompt injection, AI output executed or rendered as HTML, AI refusal handling."),
    ("A.6.2.7", "AI system technical documentation", PEOPLE, "Technical documentation is written by people."),
    ("A.6.2.8", "AI system recording of event logs", AUTOMATED, "AI call logging check (model, usage, outcome)."),
    ("A.7.2", "Data for development and enhancement of AI system", PEOPLE, _MS),
    ("A.7.3", "Acquisition of data", PEOPLE, _MS),
    ("A.7.4", "Quality of data for AI systems", PEOPLE, _MS),
    ("A.7.5", "Data provenance", EVIDENCE, "Data files committed to the repository are flagged; provenance records are kept by people."),
    ("A.7.6", "Data preparation", PEOPLE, _MS),
    ("A.8.2", "System documentation and information for users", PEOPLE, "Users must be told they are dealing with AI (also EU AI Act Art 50)."),
    ("A.8.3", "External reporting", PEOPLE, _MS),
    ("A.8.4", "Communication of incidents", PEOPLE, "Needs an incident communication plan."),
    ("A.8.5", "Information for interested parties", PEOPLE, _MS),
    ("A.9.2", "Processes for responsible use of AI systems", PEOPLE, _MS),
    ("A.9.3", "Objectives for responsible use of AI system", PEOPLE, _MS),
    ("A.9.4", "Intended use of the AI system", PEOPLE, "Intended use is documented by people; AI-output checks catch some misuse in code."),
    ("A.10.2", "Allocating responsibilities", PEOPLE, _MS),
    ("A.10.3", "Suppliers", AUTOMATED,
     "Unapproved AI providers, unapproved models, AI brokers and multiple providers are flagged; contracts are checked by people."),
    ("A.10.4", "Customers", PEOPLE, _MS),
]

# --- ISO/IEC 27001:2022 ------------------------------------------------------------------------------------
_27001 = [
    ("4.1", "Understanding the organization and its context", PEOPLE, _MS),
    ("4.2", "Understanding the needs and expectations of interested parties", PEOPLE, _MS),
    ("4.3", "Determining the scope of the information security management system", PEOPLE, _MS),
    ("4.4", "Information security management system", PEOPLE, _MS),
    ("5.1", "Leadership and commitment", PEOPLE, _MS),
    ("5.2", "Policy", PEOPLE, "TForge's information security policy goes in policies/tforge/ once approved."),
    ("5.3", "Organizational roles, responsibilities and authorities", EVIDENCE, "Project owner recorded in the profile."),
    ("6.1.1", "Actions to address risks and opportunities: general", PEOPLE, _MS),
    ("6.1.2", "Information security risk assessment", EVIDENCE, "Findings and threats from each review feed the risk assessment."),
    ("6.1.3", "Information security risk treatment", EVIDENCE, "Known issues record treatment, owner and due date."),
    ("6.2", "Information security objectives and planning to achieve them", PEOPLE, _MS),
    ("6.3", "Planning of changes", PEOPLE, _MS),
    ("7.1", "Resources", PEOPLE, _MS),
    ("7.2", "Competence", PEOPLE, _HR),
    ("7.3", "Awareness", PEOPLE, _HR),
    ("7.4", "Communication", PEOPLE, _MS),
    ("7.5", "Documented information", EVIDENCE, _EV_REPORTS),
    ("8.1", "Operational planning and control", EVIDENCE, "The deploy gate enforces the review before release."),
    ("8.2", "Information security risk assessment (operation)", EVIDENCE, "Every run re-assesses the current code."),
    ("8.3", "Information security risk treatment (operation)", EVIDENCE, "Known-issue tracking shows progress run by run."),
    ("9.1", "Monitoring, measurement, analysis and evaluation", EVIDENCE, "Nightly reviews measure findings over time."),
    ("9.2", "Internal audit", PEOPLE, _MS),
    ("9.3", "Management review", PEOPLE, _MS),
    ("10.1", "Continual improvement", EVIDENCE, "Improvement suggestions in every report."),
    ("10.2", "Nonconformity and corrective action", EVIDENCE, "Known issues record corrective action, owner and due date."),
    ("A.5.1", "Policies for information security", PEOPLE, _MS),
    ("A.5.2", "Information security roles and responsibilities", EVIDENCE, "Project owner recorded in the profile."),
    ("A.5.3", "Segregation of duties", PEOPLE, _MS),
    ("A.5.4", "Management responsibilities", PEOPLE, _MS),
    ("A.5.5", "Contact with authorities", PEOPLE, _MS),
    ("A.5.6", "Contact with special interest groups", PEOPLE, _MS),
    ("A.5.7", "Threat intelligence", EVIDENCE, "Nightly runs pick up newly published vulnerabilities in dependencies."),
    ("A.5.8", "Information security in project management", EVIDENCE, "The project profile and stage (new/existing) build security into each project."),
    ("A.5.9", "Inventory of information and other associated assets", EVIDENCE, "'Where data goes' and the dependency checks inventory services and components."),
    ("A.5.10", "Acceptable use of information and other associated assets", PEOPLE, _MS),
    ("A.5.11", "Return of assets", PEOPLE, _HR),
    ("A.5.12", "Classification of information", EVIDENCE, "The profile records the kinds of personal information each project handles."),
    ("A.5.13", "Labelling of information", PEOPLE, _MS),
    ("A.5.14", "Information transfer", AUTOMATED, "Certificate checks turned off, tokens in URLs, data sent to unapproved services."),
    ("A.5.15", "Access control", AUTOMATED, "Sensitive routes without login checks; project-specific sensitive routes."),
    ("A.5.16", "Identity management", PEOPLE, _MS),
    ("A.5.17", "Authentication information", AUTOMATED, "Committed secrets, hard-coded JWT secrets, plaintext key files, weak encoding of secrets."),
    ("A.5.18", "Access rights", AUTOMATED, "Unrestricted update functions (privilege escalation), missing login checks."),
    ("A.5.19", "Information security in supplier relationships", AUTOMATED, "Unapproved services and AI providers flagged against the profile."),
    ("A.5.20", "Addressing information security within supplier agreements", PEOPLE, "Contracts for every service in 'Where data goes'."),
    ("A.5.21", "Managing information security in the ICT supply chain", AUTOMATED,
     "Known-vulnerable dependencies, unpinned versions, missing lock files, restrictive licences."),
    ("A.5.22", "Monitoring, review and change management of supplier services", EVIDENCE, "Each run re-inventories outside services."),
    ("A.5.23", "Information security for use of cloud services", AUTOMATED, "Cloud services found in code are checked against the approved list."),
    ("A.5.24", "Information security incident management planning and preparation", PEOPLE, "Needs an incident procedure with an owner."),
    ("A.5.25", "Assessment and decision on information security events", PEOPLE, _MS),
    ("A.5.26", "Response to information security incidents", PEOPLE, _MS),
    ("A.5.27", "Learning from information security incidents", PEOPLE, _MS),
    ("A.5.28", "Collection of evidence", EVIDENCE, _EV_REPORTS),
    ("A.5.29", "Information security during disruption", PEOPLE, _MS),
    ("A.5.30", "ICT readiness for business continuity", PEOPLE, _MS),
    ("A.5.31", "Legal, statutory, regulatory and contractual requirements", EVIDENCE,
     "The compliance summary maps findings to POPIA, the EU AI Act and these standards."),
    ("A.5.32", "Intellectual property rights", AUTOMATED, "Restrictive licences (e.g. AGPL/GPL) in dependencies."),
    ("A.5.33", "Protection of records", PEOPLE, _MS),
    ("A.5.34", "Privacy and protection of personal identifiable information (PII)", AUTOMATED,
     "Personal data in logs, ID numbers in files, personal data in test data, data dumps, telemetry."),
    ("A.5.35", "Independent review of information security", PEOPLE, "Independent penetration test before go-live."),
    ("A.5.36", "Compliance with policies, rules and standards for information security", AUTOMATED,
     "This review checks the code against TForge rules on every change; policy rules once policies are supplied."),
    ("A.5.37", "Documented operating procedures", EVIDENCE, "README check covers set-up and run documentation."),
    ("A.6.1", "Screening", PEOPLE, _HR),
    ("A.6.2", "Terms and conditions of employment", PEOPLE, _HR),
    ("A.6.3", "Information security awareness, education and training", PEOPLE, _HR),
    ("A.6.4", "Disciplinary process", PEOPLE, _HR),
    ("A.6.5", "Responsibilities after termination or change of employment", PEOPLE, _HR),
    ("A.6.6", "Confidentiality or non-disclosure agreements", PEOPLE, _HR),
    ("A.6.7", "Remote working", PEOPLE, _HR),
    ("A.6.8", "Information security event reporting", PEOPLE, _HR),
    ("A.7.1", "Physical security perimeters", PEOPLE, _PHYS),
    ("A.7.2", "Physical entry", PEOPLE, _PHYS),
    ("A.7.3", "Securing offices, rooms and facilities", PEOPLE, _PHYS),
    ("A.7.4", "Physical security monitoring", PEOPLE, _PHYS),
    ("A.7.5", "Protecting against physical and environmental threats", PEOPLE, _PHYS),
    ("A.7.6", "Working in secure areas", PEOPLE, _PHYS),
    ("A.7.7", "Clear desk and clear screen", PEOPLE, _PHYS),
    ("A.7.8", "Equipment siting and protection", PEOPLE, _PHYS),
    ("A.7.9", "Security of assets off-premises", PEOPLE, _PHYS),
    ("A.7.10", "Storage media", PEOPLE, _PHYS),
    ("A.7.11", "Supporting utilities", PEOPLE, _PHYS),
    ("A.7.12", "Cabling security", PEOPLE, _PHYS),
    ("A.7.13", "Equipment maintenance", PEOPLE, _PHYS),
    ("A.7.14", "Secure disposal or re-use of equipment", PEOPLE, _PHYS),
    ("A.8.1", "User end point devices", PEOPLE, _MS),
    ("A.8.2", "Privileged access rights", AUTOMATED, "Admin and database routes without login checks; containers running as root."),
    ("A.8.3", "Information access restriction", AUTOMATED, "Sensitive routes without login checks; raw SQL endpoints."),
    ("A.8.4", "Access to source code", PEOPLE, "Repository access is managed in Bitbucket/GitHub, not in the code."),
    ("A.8.5", "Secure authentication", AUTOMATED,
     "Login error enumeration, tokens in URLs or localStorage, insecure random tokens, password hashing, rate limiting."),
    ("A.8.6", "Capacity management", PEOPLE, _MS),
    ("A.8.7", "Protection against malware", PEOPLE, _MS),
    ("A.8.8", "Management of technical vulnerabilities", AUTOMATED, "pip-audit, npm audit and Trivy on every run, and nightly."),
    ("A.8.9", "Configuration management", AUTOMATED, "Debug mode, permissive CORS, container and IaC misconfiguration (Trivy), committed .env files."),
    ("A.8.10", "Information deletion", PEOPLE, "Retention and deletion periods must be defined."),
    ("A.8.11", "Data masking", AUTOMATED, "Personal data and credentials written to logs unmasked."),
    ("A.8.12", "Data leakage prevention", AUTOMATED,
     "Committed secrets and data dumps, personal data in logs, telemetry, unapproved outside services."),
    ("A.8.13", "Information backup", PEOPLE, _MS),
    ("A.8.14", "Redundancy of information processing facilities", PEOPLE, _MS),
    ("A.8.15", "Logging", AUTOMATED, "Security event logging and AI call logging checks; silent exception handling."),
    ("A.8.16", "Monitoring activities", PEOPLE, _MS),
    ("A.8.17", "Clock synchronization", PEOPLE, _MS),
    ("A.8.18", "Use of privileged utility programs", PEOPLE, _MS),
    ("A.8.19", "Installation of software on operational systems", PEOPLE, _MS),
    ("A.8.20", "Networks security", PEOPLE, "Network security is checked in the live phase, not in code."),
    ("A.8.21", "Security of network services", AUTOMATED, "Certificate checking turned off (TLS)."),
    ("A.8.22", "Segregation of networks", PEOPLE, _MS),
    ("A.8.23", "Web filtering", PEOPLE, _MS),
    ("A.8.24", "Use of cryptography", AUTOMATED, "Base64 used as encryption, TLS checks off, weak hashes and crypto (Bandit)."),
    ("A.8.25", "Secure development life cycle", EVIDENCE, "This review runs on every change and blocks releases that fail."),
    ("A.8.26", "Application security requirements", EVIDENCE, "Project profile and new-project security requirements checklist."),
    ("A.8.27", "Secure system architecture and engineering principles", EVIDENCE,
     "Good-practice checks (login middleware, validation, security headers, environments)."),
    ("A.8.28", "Secure coding", AUTOMATED, "All code-pattern rules: injection, XSS, shell, eval, secrets, unsafe settings."),
    ("A.8.29", "Security testing in development and acceptance", AUTOMATED,
     "This review is the security test; reports are the record. Automated tests check."),
    ("A.8.30", "Outsourced development", EVIDENCE, "The same review applies to code from outside developers."),
    ("A.8.31", "Separation of development, test and production environments", AUTOMATED, "Environment-separation check."),
    ("A.8.32", "Change management", EVIDENCE, "Changelog and CI checks; the deploy gate records each change's review."),
    ("A.8.33", "Test information", AUTOMATED, "Real-looking personal data and ID numbers in test or seed data."),
    ("A.8.34", "Protection of information systems during audit testing", EVIDENCE,
     "The review reads code only and never tests live systems without permission."),
]

# --- ISO 9001:2015 -----------------------------------------------------------------------------------------
_9001 = [
    ("4.1", "Understanding the organization and its context", PEOPLE, _MS),
    ("4.2", "Understanding the needs and expectations of interested parties", PEOPLE, _MS),
    ("4.3", "Determining the scope of the quality management system", PEOPLE, _MS),
    ("4.4", "Quality management system and its processes", EVIDENCE, "Code review is one defined, repeatable process with recorded output."),
    ("5.1", "Leadership and commitment", PEOPLE, _MS),
    ("5.2", "Policy", PEOPLE, _MS),
    ("5.3", "Organizational roles, responsibilities and authorities", EVIDENCE, "Project owner recorded in the profile."),
    ("6.1", "Actions to address risks and opportunities", EVIDENCE, "Threats and improvements in every report."),
    ("6.2", "Quality objectives and planning to achieve them", PEOPLE, _MS),
    ("6.3", "Planning of changes", PEOPLE, _MS),
    ("7.1.5", "Monitoring and measuring resources", EVIDENCE, "The reviewer's own accuracy is measured (planted flaws, AI evaluation)."),
    ("7.1.6", "Organizational knowledge", EVIDENCE, "Rules, fix examples and lessons from past reviews are kept in the reviewer."),
    ("7.2", "Competence", PEOPLE, _HR),
    ("7.3", "Awareness", PEOPLE, _HR),
    ("7.4", "Communication", EVIDENCE, "The plain-English summary communicates results to non-developers."),
    ("7.5", "Documented information", AUTOMATED, "README and changelog checks; reports are retained documented information."),
    ("8.1", "Operational planning and control", EVIDENCE, "The deploy gate."),
    ("8.2", "Requirements for products and services", PEOPLE, _MS),
    ("8.3.2", "Design and development planning", EVIDENCE, "New-project stage plans security in from the first commit."),
    ("8.3.3", "Design and development inputs", EVIDENCE, "The project profile records requirements (data, users, regulations, approved services)."),
    ("8.3.4", "Design and development controls", AUTOMATED, "Every change is reviewed; automated tests check; results recorded."),
    ("8.3.5", "Design and development outputs", EVIDENCE, "Reports confirm outputs meet the security requirements before release."),
    ("8.3.6", "Design and development changes", EVIDENCE, "Each change's review is recorded with its commit."),
    ("8.4", "Control of externally provided processes, products and services", AUTOMATED,
     "Third-party libraries and outside services checked (vulnerabilities, licences, approval)."),
    ("8.5.1", "Control of production and service provision", EVIDENCE, "Releases pass the gate first."),
    ("8.5.2", "Identification and traceability", EVIDENCE, "Every report records the commit, tool version, rules version and profile."),
    ("8.5.3", "Property belonging to customers or external providers", AUTOMATED,
     "Customer personal data protected: logging, test data, dumps, outside services."),
    ("8.5.4", "Preservation", PEOPLE, _MS),
    ("8.5.5", "Post-delivery activities", EVIDENCE, "Nightly reviews keep checking released code."),
    ("8.5.6", "Control of changes", EVIDENCE, "Changelog check; each change reviewed before release."),
    ("8.6", "Release of products and services", AUTOMATED, "Release gate: a review that is Blocked or Not ready yet stops the release."),
    ("8.7", "Control of nonconforming outputs", AUTOMATED, "Failing code is blocked; BLOCKERs can never be parked."),
    ("9.1", "Monitoring, measurement, analysis and evaluation", EVIDENCE, "Findings tracked over time."),
    ("9.2", "Internal audit", PEOPLE, _MS),
    ("9.3", "Management review", PEOPLE, _MS),
    ("10.1", "Improvement: general", EVIDENCE, "Improvement suggestions in every report."),
    ("10.2", "Nonconformity and corrective action", EVIDENCE, "Known issues record corrective action, owner and due date."),
    ("10.3", "Continual improvement", EVIDENCE, "'Worth improving, even if passed' section."),
]

ITEMS: list[Item] = (
    [Item("ISO42001", *t) for t in _42001] + [Item("ISO27001", *t) for t in _27001] + [Item("ISO9001", *t) for t in _9001]
)
BY_CODE = {i.code: i for i in ITEMS}

# Which finding categories and rule IDs evidence each AUTOMATED item (beyond explicit metadata.regulations).
AUTOMATED_MAP: dict[str, set[str]] = {
    "ISO42001-A.6.2.4": {"HYG-NO-TESTS"},
    "ISO42001-A.6.2.6": {"ai-risk"},
    "ISO42001-A.6.2.8": set(),
    "ISO42001-A.10.3": {"ai-provider"},
    "ISO27001-A.5.14": {"transport", "TF-TOKEN-IN-URL", "PROFILE-UNAPPROVED-SERVICE"},
    "ISO27001-A.5.15": {"authorization"},
    "ISO27001-A.5.17": {"secrets"},
    "ISO27001-A.5.18": {"TF-UNRESTRICTED-UPDATE-PATCH", "authorization"},
    "ISO27001-A.5.19": {"data-egress", "ai-provider"},
    "ISO27001-A.5.21": {"dependencies", "licensing"},
    "ISO27001-A.5.23": {"PROFILE-UNAPPROVED-SERVICE"},
    "ISO27001-A.5.32": {"licensing"},
    "ISO27001-A.5.34": {"privacy"},
    "ISO27001-A.5.36": {"*"},
    "ISO27001-A.8.2": {"TF-JS-ROUTE-NO-AUTH", "HYG-DOCKER-ROOT"},
    "ISO27001-A.8.3": {"authorization"},
    "ISO27001-A.8.5": {"authentication"},
    "ISO27001-A.8.8": {"dependencies"},
    "ISO27001-A.8.9": {"configuration"},
    "ISO27001-A.8.11": {"TF-PII-IN-LOGS", "TF-PII-IN-LOGS-JS"},
    "ISO27001-A.8.12": {"secrets", "privacy", "data-egress"},
    "ISO27001-A.8.15": {"reliability"},
    "ISO27001-A.8.21": {"transport"},
    "ISO27001-A.8.24": {"cryptography", "transport"},
    "ISO27001-A.8.28": {"injection", "secrets", "authorization", "authentication", "cryptography", "ai-risk", "security"},
    "ISO27001-A.8.29": {"quality"},
    "ISO27001-A.8.31": set(),
    "ISO27001-A.8.33": {"PII-IN-TEST-DATA", "PII-SA-ID-NUMBER"},
    "ISO9001-7.5": set(),
    "ISO9001-8.3.4": {"quality"},
    "ISO9001-8.4": {"dependencies", "data-egress", "ai-provider", "licensing"},
    "ISO9001-8.5.3": {"privacy"},
    "ISO9001-8.6": {"*"},
    "ISO9001-8.7": {"*"},
}
# Items whose evidence comes from the good-practice check of the same name (missing practice = improvement).
PRACTICE_MAP = {
    "ISO42001-A.6.2.8": "AI call logging", "ISO42001-A.6.2.4": "AI refusals",
    "ISO27001-A.8.15": "Security logging", "ISO27001-A.8.31": "Environments", "ISO27001-A.8.5": "Rate limiting",
    "ISO9001-7.5": "Documentation", "ISO9001-8.5.6": "Change records", "ISO27001-A.8.32": "Change records",
}


def counts(standard: str) -> dict[str, int]:
    out = {AUTOMATED: 0, EVIDENCE: 0, PEOPLE: 0}
    for i in ITEMS:
        if i.standard == standard:
            out[i.treatment] += 1
    return out


def findings_for(code: str, findings: list) -> list:
    """The findings that relate to one clause. Both the compliance table and the coverage table use this."""
    from .models import Severity
    from .regulations import clauses_for
    keys = AUTOMATED_MAP.get(code, set())
    return [f for f in findings if code in clauses_for(f) or f.category in keys or f.rule_id in keys
            or ("*" in keys and f.severity >= Severity.MED)]


def coverage(review) -> list[dict]:
    """Status of every item for this review: issues found, no issues found, practice missing, evidence, people."""
    from .models import Severity
    from .regulations import clauses_for
    findings = [f for f in review.findings if f.tool != "ai-review"]
    strengths = {s["area"] for r in review.results for s in r.strengths}
    improvements = {s["area"] for r in review.results for s in r.improvements}
    rows = []
    for item in ITEMS:
        row = {"standard": item.standard, "id": item.id, "title": item.title, "treatment": item.treatment,
               "how": item.how, "findings": 0, "worst": None,
               # Organisational duties are notifications: never passed or failed, they are not about the code.
               "status": "notification" if item.treatment == PEOPLE else item.treatment}
        if item.treatment == AUTOMATED:
            keys = AUTOMATED_MAP.get(item.code, set())
            hits = findings_for(item.code, findings)
            practice = PRACTICE_MAP.get(item.code)
            if hits:
                row.update(status="issues", findings=len(hits), worst=max(f.severity for f in hits).name)
            elif practice and practice in improvements:
                row["status"] = "gap"
            elif practice and practice not in strengths and not keys:
                row["status"] = "not-applicable"
            else:
                row["status"] = "clear"
        rows.append(row)
    return rows
