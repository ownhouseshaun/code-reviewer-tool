"""The project profile: what makes this project different from the default checks.

It lives in the project as `.code-reviewer.yml`, so it travels with the code and changes to it are reviewed.
The first time `code-reviewer` runs in a project without one, it asks a few questions and writes it.
Without a profile (for example in an automated run) the default checks still run, the AI review stays off,
and the report says the profile is missing.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

PROFILE_FILE = ".code-reviewer.yml"

TEMPLATE = """\
# code-reviewer project profile. Keep it in the project; review changes to it like code.
# Every field changes what the reviewer checks. See docs/profile.md in the code-reviewer repo.

project:
  name: {name}
  owner: {owner}                # signs off exceptions and known issues
  description: {description}

# new      = nothing built yet: strict from the first commit, no parked issues
# existing = already built: current problems are recorded as known issues with owners and due dates
stage: {stage}

# internal = staff only, on the office network or VPN;  public = reachable from the internet
exposure: {exposure}

users: {users}                  # any of: staff, customers, public, children

data:                           # what personal information the project handles (POPIA)
  personal_information: {personal}
  special_personal_information: {special}   # health, religion, race, biometrics, criminal record (POPIA s26)
  children: {children}
  financial: {financial}
  card_payments: {cards}       # turns on PCI DSS checks

regions: {regions}              # where users are; EU turns on GDPR checks

ai:
  uses_ai: {uses_ai}
  approved_providers: {providers}   # any AI provider in the code that is not listed here is a finding
  approved_models: {models}         # any model name in the code that is not listed here is a finding
  ai_review: {ai_review}            # allow redacted code to be sent to Claude for the AI review

# Outside services the project is allowed to send data to. Anything else found in the code is a finding.
# Use the names shown under "Where data goes" in the report.
approved_services: {services}

sensitive_routes: {routes}            # extra routes that must require login, e.g. [/billing, /export]
staff_only_routes: {staff_routes}     # routes only staff or admins may use: each must check the role, e.g. [/claims/import]

notes: {notes}                       # anything a reviewer should know; also given to the AI review as context

review:
  strictness: {gate}             # strict (default) = fail at MED; standard = fail at HIGH, only by the owner's choice
  test_code: {test_code}         # relaxed = issues only in test code are noted at LOW; strict = full severity
  skip_paths: {skip}             # folders left out of the review, e.g. [vendor, docs/generated]; listed in the report
"""

QUESTIONS = [
    ("name", "Project name", None),
    ("owner", "Who owns it (signs off exceptions)?", None),
    ("description", "One line: what does it do?", ""),
    ("stage", "Is it a new project or already built? [new/existing]", "existing"),
    ("exposure", "Who can reach it? [internal/public]", "internal"),
    ("users", "Who uses it? (comma list: staff, customers, public, children)", "staff"),
    ("personal", "Does it handle personal information? [y/n]", "y"),
    ("special", "Special personal information (health, biometrics, religion, criminal record)? [y/n]", "n"),
    ("children", "Information about children? [y/n]", "n"),
    ("financial", "Financial information? [y/n]", "n"),
    ("cards", "Card payments? [y/n]", "n"),
    ("regions", "Where are its users? (comma list, e.g. ZA, EU)", "ZA"),
    ("uses_ai", "Does it use AI? [y/n]", "y"),
    ("providers", "Approved AI providers (comma list)", ""),
    ("models", "Approved AI models (comma list)", ""),
    ("ai_review", "Allow redacted code to be sent to Claude for the AI review? [y/n]", "y"),
    ("services", "Approved outside services (comma list, can be empty)", ""),
    ("gate", "How strict? strict = fail at MED (recommended), standard = fail at HIGH [strict/standard]", "strict"),
    ("test_code", "Issues only in test code: relaxed (noted at LOW) or strict (full severity)? [relaxed/strict]", "relaxed"),
    ("skip", "Folders to leave out of the review (comma list, can be empty)", ""),
]


@dataclass
class Profile:
    present: bool = False
    name: str = ""
    owner: str = ""
    stage: str = "existing"
    exposure: str = "internal"
    users: list[str] = field(default_factory=lambda: ["staff"])
    data: dict = field(default_factory=dict)
    regions: list[str] = field(default_factory=lambda: ["ZA"])
    ai: dict = field(default_factory=dict)
    approved_services: list[str] | None = None   # None = not declared, so not enforced
    sensitive_routes: list[str] = field(default_factory=list)
    staff_only_routes: list[str] = field(default_factory=list)
    notes: str = ""
    description: str = ""
    strictness: str = "strict"     # strict (default: fail at MED) | standard (owner's choice: fail at HIGH)
    test_code: str = "relaxed"     # relaxed | strict
    skip_paths: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def internet_facing(self) -> bool:
        """Reachable from the internet, or used by customers or the public."""
        return self.exposure == "public" or any(u in ("customers", "public") for u in self.users)

    @property
    def sensitive_data(self) -> list[str]:
        """The kinds of higher-risk personal information the profile declares."""
        names = {"special_personal_information": "special personal information", "children": "children's information",
                 "financial": "financial information", "card_payments": "card payments"}
        out = [label for key, label in names.items() if self.data.get(key)]
        if "children" in self.users and "children's information" not in out:
            out.append("children's information")
        return out

    @property
    def is_public(self) -> bool:
        return self.exposure == "public"

    @property
    def ai_review_allowed(self) -> bool:
        return self.present and bool(self.ai.get("ai_review"))

    @property
    def approved_providers(self) -> list[str] | None:
        return self.ai.get("approved_providers") if self.present and "approved_providers" in self.ai else None

    @property
    def approved_models(self) -> list[str] | None:
        return self.ai.get("approved_models") if self.present and "approved_models" in self.ai else None

    def applicable_regulations(self) -> list[str]:
        regs = ["POPIA (Act 4 of 2013)", "ISO/IEC 27001:2022 (information security)",
                "ISO 9001:2015 (quality management)"]
        if self.ai.get("uses_ai", True):
            regs += ["EU AI Act (as a benchmark; binding if EU users)", "ISO/IEC 42001:2023 (AI management)"]
        if any(r.upper() in ("EU", "EEA") for r in self.regions):
            regs.append("GDPR (EU users)")
        if self.data.get("card_payments"):
            regs.append("PCI DSS (card payments)")
        if self.data.get("special_personal_information"):
            regs.append("POPIA s26 special personal information")
        if self.data.get("children") or "children" in self.users:
            regs.append("POPIA s34 children's personal information")
        return regs


def _as_list(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [x.strip() for x in v.split(",") if x.strip()]
    return [str(x) for x in v]


def load(root: Path) -> Profile:
    path = root / PROFILE_FILE
    if not path.exists():
        return Profile(problems=[f"No project profile ({PROFILE_FILE}). Default checks only; AI review off."])
    try:
        raw = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as exc:
        return Profile(problems=[f"{PROFILE_FILE} could not be read: {exc}. Default checks only; AI review off."])
    p = Profile(present=True)
    proj = raw.get("project") or {}
    p.name, p.owner = str(proj.get("name") or ""), str(proj.get("owner") or "")
    p.stage = str(raw.get("stage", "existing")).lower()
    p.exposure = str(raw.get("exposure", "internal")).lower()
    p.users = _as_list(raw.get("users", ["staff"]))
    p.data = raw.get("data") or {}
    p.regions = _as_list(raw.get("regions", ["ZA"]))
    p.ai = raw.get("ai") or {}
    # An empty list means "not decided yet", not "nothing allowed": the check stays off and the profile says so,
    # instead of flagging every provider or model in the code.
    for k in ("approved_providers", "approved_models"):
        if k in p.ai:
            p.ai[k] = _as_list(p.ai[k])
            if not p.ai[k]:
                del p.ai[k]
                # With uses_ai: false the stricter check applies instead: any AI provider in the code is flagged.
                if p.ai.get("uses_ai", True) not in (False, "n", "no", "false"):
                    p.problems.append(f"ai.{k} is empty, so that check is off until the owner fills it in.")
    p.approved_services = _as_list(raw["approved_services"]) if raw.get("approved_services") else None
    p.sensitive_routes = _as_list(raw.get("sensitive_routes"))
    p.staff_only_routes = _as_list(raw.get("staff_only_routes"))
    p.notes = str(raw.get("notes") or "")
    p.description = str(proj.get("description") or "")
    rv = raw.get("review") or {}
    p.strictness = str(rv.get("strictness", "strict")).lower()
    p.test_code = str(rv.get("test_code", "relaxed")).lower()
    p.skip_paths = [x.strip().strip("/") for x in _as_list(rv.get("skip_paths")) if x.strip().strip("/")]
    if p.strictness not in ("standard", "strict"):
        p.problems.append(f"review.strictness {p.strictness!r} not understood; treated as 'strict' to be safe")
        p.strictness = "strict"
    if p.test_code not in ("relaxed", "strict"):
        p.problems.append(f"review.test_code {p.test_code!r} not understood; treated as 'strict' to be safe")
        p.test_code = "strict"
    for sp in p.skip_paths:
        if sp.startswith("..") or sp.startswith("/") or sp in (".", ""):
            p.problems.append(f"review.skip_paths entry {sp!r} ignored: give a folder inside the project")
    p.skip_paths = [sp for sp in p.skip_paths if not (sp.startswith("..") or sp in (".", ""))]
    if p.stage not in ("new", "existing"):
        p.problems.append(f"stage {p.stage!r} not understood; treated as 'existing'")
        p.stage = "existing"
    if p.exposure not in ("internal", "public"):
        p.problems.append(f"exposure {p.exposure!r} not understood; treated as 'public' to be safe")
        p.exposure = "public"
    if not p.owner:
        p.problems.append("No owner in the profile: nobody can sign off exceptions or known issues.")
    return p


def _yn(v: str) -> str:
    return "true" if v.strip().lower() in ("y", "yes", "true", "1") else "false"


def _ylist(v: str) -> str:
    """A comma list as a YAML list. Entries are quoted where YAML needs it, so a name with ':' or ']' in it can
    never break the profile file."""
    return yaml.safe_dump(_as_list(v), default_flow_style=True, width=10**6).strip()


def render(answers: dict[str, str]) -> str:
    a = dict(answers)
    for k in ("personal", "special", "children", "financial", "cards", "uses_ai", "ai_review"):
        a[k] = _yn(a.get(k, "n"))
    a.setdefault("gate", "strict")
    a.setdefault("test_code", "relaxed")
    a["gate"] = a["gate"].strip().lower() if a["gate"].strip().lower() in ("standard", "strict") else "strict"
    a["test_code"] = a["test_code"].strip().lower() if a["test_code"].strip().lower() in ("relaxed", "strict") else "relaxed"
    for k in ("users", "regions", "providers", "models", "services", "routes", "staff_routes", "skip"):
        a[k] = _ylist(a.get(k, ""))
    for k in ("name", "owner", "description", "notes"):
        a[k] = yaml.safe_dump(a.get(k, ""), default_style='"').strip()
    a["stage"] = a.get("stage", "existing").strip().lower()
    a["exposure"] = a.get("exposure", "internal").strip().lower()
    return TEMPLATE.format(**a)


def interactive_init(root: Path, ask=input, say=print) -> Path:
    say(f"No {PROFILE_FILE} in this project. A few questions to set it up (Enter accepts the [default]):")
    answers = {}
    for key, question, default in QUESTIONS:
        if key == "name":
            default = root.resolve().name
        while True:
            hint = f" [{default}]" if default not in (None, "") else ""
            reply = ask(f"  {question}{hint}: ").strip()
            if reply or default is not None:
                answers[key] = reply or (default or "")
                break
    path = root / PROFILE_FILE
    path.write_text(render(answers))
    say(f"Wrote {path}. Commit it with the project.")
    return path


def can_ask() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def to_answers(p: "Profile", description: str | None = None) -> dict[str, str]:
    """The reverse of render(): a loaded profile as form answers, so the apps can show it as a form."""
    yn = lambda v: "y" if v else "n"  # noqa: E731
    return {
        "name": p.name, "owner": p.owner, "description": p.description if description is None else description,
        "stage": p.stage, "exposure": p.exposure,
        "users": ", ".join(p.users), "personal": yn(p.data.get("personal_information")),
        "special": yn(p.data.get("special_personal_information")), "children": yn(p.data.get("children")),
        "financial": yn(p.data.get("financial")), "cards": yn(p.data.get("card_payments")),
        "regions": ", ".join(p.regions), "uses_ai": yn(p.ai.get("uses_ai", True)),
        "providers": ", ".join(p.ai.get("approved_providers") or []),
        "models": ", ".join(p.ai.get("approved_models") or []), "ai_review": yn(p.ai.get("ai_review")),
        "services": ", ".join(p.approved_services or []), "routes": ", ".join(p.sensitive_routes),
        "staff_routes": ", ".join(p.staff_only_routes), "notes": p.notes,
        "gate": p.strictness, "test_code": p.test_code, "skip": ", ".join(p.skip_paths),
    }
