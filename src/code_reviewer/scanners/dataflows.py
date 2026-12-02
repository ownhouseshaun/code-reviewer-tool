"""Where data goes: every outside service the code talks to, found from URLs, SDK imports and dependencies.

This is an inventory, not a verdict. Each external processor needs a contract (POPIA s20-21) and, outside
South Africa, a transfer basis (s72). The report lists them so a person can check that paperwork exists.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from ..models import Finding, ScannerResult, Severity, Status
from .base import Scanner, iter_files, rel

TEXT_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".java", ".cs", ".rb", ".php",
                 ".yaml", ".yml", ".json", ".toml", ".env.example", ".sh", ".html", "Dockerfile")
URL = re.compile(r"""https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?""")

# (pattern on host or package name, service, kind)
KNOWN = [
    (r"anthropic", "Anthropic", "AI provider"),
    (r"openai", "OpenAI", "AI provider"),
    (r"openrouter", "OpenRouter (AI broker)", "AI provider"),
    (r"groq", "Groq", "AI provider"),
    (r"deepseeksvc\.com", "DeepSeek telemetry", "Telemetry"),
    (r"deepseek\.com|^@?deepseek", "DeepSeek", "AI provider"),
    (r"perplexity\.ai|perplexity", "Perplexity", "AI provider"),
    (r"api\.exa\.ai|exa-js|^exa_py", "Exa (web search API)", "Search service"),
    (r"e2b\.dev|^@?e2b", "E2B (code sandbox)", "Cloud service"),
    (r"generativelanguage\.googleapis|google[.-]generativeai|@google/genai|vertexai", "Google AI", "AI provider"),
    (r"mistral", "Mistral", "AI provider"),
    (r"cohere", "Cohere", "AI provider"),
    (r"huggingface\.co|hf\.co", "Hugging Face", "AI provider"),
    (r"supabase", "Supabase", "Database / backend host"),
    (r"firebase|firestore", "Google Firebase", "Database / backend host"),
    (r"mongodb\.net|mongodb\+srv", "MongoDB Atlas", "Database / backend host"),
    (r"amazonaws\.com|boto3|@aws-sdk", "Amazon Web Services", "Cloud service"),
    (r"azure|windows\.net", "Microsoft Azure", "Cloud service"),
    (r"onrender\.com|render\.com", "Render", "Hosting"),
    (r"vercel", "Vercel", "Hosting"),
    (r"netlify", "Netlify", "Hosting"),
    (r"herokuapp|heroku", "Heroku", "Hosting"),
    (r"atlassian\.net|atlassian\.com", "Atlassian (Jira/Confluence)", "Business system"),
    (r"slack\.com|hooks\.slack", "Slack", "Messaging"),
    (r"postmarkapp|^postmark", "Postmark (email)", "Messaging"),
    (r"sendgrid", "SendGrid (email)", "Messaging"),
    (r"mailgun", "Mailgun (email)", "Messaging"),
    (r"resend\.com|^resend$", "Resend (email)", "Messaging"),
    (r"smtp\.", "Email service (SMTP)", "Messaging"),
    (r"twilio|clickatell", "SMS service", "Messaging"),
    (r"stripe|payfast|paystack|peach", "Payment provider", "Payments"),
    (r"smith\.langchain|^langsmith|LANGCHAIN_TRACING|LANGSMITH_", "LangSmith (AI tracing)", "Telemetry"),
    (r"langfuse|helicone|arize|wandb", "AI tracing service", "Telemetry"),
    (r"sentry", "Sentry", "Telemetry"),
    (r"posthog|mixpanel|segment|amplitude|hotjar|fullstory|logrocket|google-analytics|googletagmanager|clarity\.ms", "Analytics", "Telemetry"),
    (r"datadog|newrelic", "Monitoring SaaS", "Telemetry"),
]
# Hosts that are documentation, schemas or placeholders, not data destinations.
IGNORE_HOST = re.compile(r"(^|\.)(example\.(com|org|net)|w3\.org|schema\.org|json-schema\.org|schemastore\.org|"
                         r"mozilla\.org|python\.org|npmjs\.(com|org)|pypi\.org|readthedocs\.io|"
                         r"github\.com|githubusercontent\.com|shields\.io|creativecommons\.org|apache\.org|"
                         r"opensource\.org|semver\.org|ietf\.org|wikipedia\.org|fonts\.googleapis\.com|fonts\.gstatic\.com|"
                         r"cdnjs\.cloudflare\.com|unpkg\.com|jsdelivr\.net|localhost|"
                         r"[a-z0-9-]+\.(invalid|test|example|localhost)|yourcompany\.com|nodejs\.org)$", re.I)
PY_IMPORT = re.compile(r"^\s*(?:import|from)\s+([a-zA-Z0-9_.]+)", re.M)
JS_IMPORT = re.compile(r"""(?:from\s+|require\()\s*['"]([@a-zA-Z0-9_./-]+)['"]""")


def _is_test(path: str) -> bool:
    return bool(re.search(r"(^|/)(tests?|__tests__|spec|e2e|__snapshots__)/|(^|/)test_[^/]*$|_test\.[a-z]+$|"
                          r"\.(test|spec|e2e)\.[a-z]+$", path))


def _is_internal(host: str) -> bool:
    if host.endswith((".local", ".internal", ".lan", ".corp")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


def _classify(name: str) -> tuple[str, str]:
    for pat, service, kind in KNOWN:
        if re.search(pat, name, re.I):
            return service, kind
    return "", "Other external host"


class DataFlowScanner(Scanner):
    name = "data-flows"
    covers = "Every outside service the code sends data to (URLs, SDKs, dependencies), for the processor register"

    def __init__(self, profile=None):
        self.profile = profile

    def scan(self, root: Path) -> ScannerResult:
        dest: dict[str, dict] = {}

        def add(key: str, service: str, kind: str, evidence: str, where: str):
            d = dest.setdefault(key, {"service": service or key, "kind": kind, "evidence": set(), "files": set()})
            d["evidence"].add(evidence)
            d["files"].add(where)

        for p in iter_files(root, TEXT_SUFFIXES):
            r = rel(root, p)
            if "/fixtures/" in f"/{r}" or p.name.endswith((".lock", "-lock.json")) or _is_test(r):
                continue  # tests and fixtures don't send data in production
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            for host in {m.group(1).lower() for m in URL.finditer(text)}:
                if IGNORE_HOST.search(host) or _is_internal(host):
                    continue
                service, kind = _classify(host)
                add(service or host, service, kind, host, r)
            # AI tracing switched on through the environment sends every prompt and reply to the tracing service
            for m in re.finditer(r"""["']?(LANGCHAIN_TRACING_V2|LANGSMITH_TRACING)["']?[\s\]=:,]+["']?true""", text, re.I):
                add("LangSmith (AI tracing)", "LangSmith (AI tracing)", "Telemetry", m.group(1), r)
            mods = PY_IMPORT.findall(text) if p.suffix == ".py" else JS_IMPORT.findall(text) if p.suffix in (
                ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs") else []
            for mod in mods:
                service, kind = _classify(mod)
                if service:
                    add(service, service, kind, f"imports {mod}", r)
            if p.name == "package.json":
                try:
                    pkg = json.loads(text)
                except ValueError:
                    pkg = {}
                for dep in {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}:
                    service, kind = _classify(dep)
                    if service:
                        add(service, service, kind, f"depends on {dep}", r)
        for p in iter_files(root):
            if re.fullmatch(r"requirements.*\.txt", p.name):
                for line in p.read_text(errors="replace").splitlines():
                    pkg = re.split(r"[<>=~!\[ ;]", line.strip(), maxsplit=1)[0]
                    service, kind = _classify(pkg) if pkg and not pkg.startswith("#") else ("", "")
                    if service:
                        add(service, service, kind, f"depends on {pkg}", rel(root, p))

        inventory = sorted(
            ({"service": d["service"], "kind": d["kind"], "evidence": sorted(d["evidence"])[:4],
              "files": sorted(d["files"])[:5]} for d in dest.values()),
            key=lambda d: (d["kind"] != "AI provider", d["kind"], d["service"]))

        findings = []
        ai = [d for d in inventory if d["kind"] == "AI provider"]
        if len(ai) > 1:
            findings.append(Finding(
                "DATA-MULTIPLE-AI-PROVIDERS", Severity.MED,
                f"Prompts can go to {len(ai)} different AI providers: " + ", ".join(d["service"] for d in ai),
                ai[0]["files"][0], None, "built-in", evidence="; ".join(d["service"] for d in ai),
                why="Each provider is a separate operator that sees the prompts. Each needs a contract (POPIA s21) "
                    "and, outside South Africa, a transfer basis (s72). More providers means more places data can leak.",
                fix="Consolidate on the approved provider, or record each one in the processor register.",
                category="data-egress", regulations=["POPIA-21", "POPIA-72", "ISO42001-A.10.3"]))
        broker = next((d for d in ai if "broker" in d["service"].lower()), None)
        if broker:
            findings.append(Finding(
                "DATA-AI-BROKER", Severity.MED, f"AI calls go through a broker: {broker['service']}",
                broker["files"][0], None, "built-in", evidence=", ".join(broker["evidence"]),
                why="A broker is an extra company in the path that sees every prompt and chooses which model "
                    "provider receives it. That is an extra operator (POPIA s21) and an unknown transfer (s72).",
                fix="Call the approved provider directly, or record the broker and its sub-processors in the register.",
                category="ai-provider", regulations=["POPIA-21", "POPIA-72", "ISO42001-A.10.3"]))
        findings += profile_checks(self.profile, root, inventory)
        result = ScannerResult(self.name, self.covers, Status.RAN,
                               f"{len(inventory)} outside service(s) found", findings)
        result.inventory = inventory
        return result


PROFILE_NAME = ".code-reviewer.yml"
# Real model names only: a family followed by a version or size word. "claude-code", "deepseek-harness-sdk" and
# "deepseek-official" are products, packages and route names, not models.
MODEL_ID = re.compile(r"""["'`]((?:(?:openai|anthropic|google|meta-llama|mistralai|deepseek|deepseek-ai)/)?(?:"""
                      r"""claude-(?:opus|sonnet|haiku|instant|[0-9])[a-z0-9.-]*|"""
                      r"""gpt-(?:[0-9]|oss)[a-z0-9.-]*|o[134](?:-mini|-pro)?|"""
                      r"""gemini-(?:[0-9]|pro|flash|ultra|nano)[a-z0-9.-]*|"""
                      r"""llama-?[0-9][a-z0-9.-]*|"""
                      r"""(?:mistral|mixtral|codestral|ministral)-(?:large|medium|small|tiny|nemo|saba|[0-9])[a-z0-9.-]*|"""
                      r"""deepseek-(?:chat|reasoner|coder|r[0-9]|v[0-9]|vl|math|prover|llm)[a-z0-9.-]*|"""
                      r"""command-r[a-z0-9.-]*|grok-[0-9][a-z0-9.-]*|whisper-[0-9][a-z0-9.-]*))["'`]""", re.I)
NOT_A_MODEL = re.compile(r"\.(md|json|ya?ml|toml|txt|py|ts|js|exe|bin)$|-(sdk|runtime|harness|client|api|bin)\b", re.I)
DOMAIN_LIKE = re.compile(r"\.(com|ai|io|net|org|co|dev|app)$", re.I)  # llama-api.com is a web address, not a model
CODE_ONLY = (".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".java", ".cs", ".rb", ".php",
             ".yaml", ".yml", ".json", ".toml")


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _approved(service: str, approved: list[str]) -> bool:
    n = _norm(service)
    return any(_norm(a) and (_norm(a) in n or n in _norm(a)) for a in approved)


def profile_checks(p, root: Path, inventory: list[dict]) -> list[Finding]:
    """Checks the project profile switches on: unapproved AI providers, services and models."""
    if p is None or not p.present:
        return []
    out: list[Finding] = []
    providers = p.approved_providers
    for d in inventory:
        if d["kind"] == "AI provider" and providers is not None and not _approved(d["service"], providers):
            out.append(Finding(
                "PROFILE-UNAPPROVED-AI-PROVIDER", Severity.HIGH,
                f"AI provider not approved for this project: {d['service']}", d["files"][0], None, "built-in",
                evidence=", ".join(d["evidence"]),
                why=f"The project profile allows only {', '.join(providers) or 'no AI providers'}. Prompts sent here "
                    "go to a company the project has not approved, without a checked contract or transfer basis.",
                fix="Remove the call or route it to an approved provider; if it should be allowed, add it to "
                    "ai.approved_providers in .code-reviewer.yml with the owner's sign-off.",
                category="ai-provider", regulations=["POPIA-21", "POPIA-72", "ISO42001-A.10.3"]))
        elif d["kind"] not in ("AI provider", "Other external host") and p.approved_services is not None \
                and not _approved(d["service"], p.approved_services):
            out.append(Finding(
                "PROFILE-UNAPPROVED-SERVICE", Severity.HIGH,
                f"Outside service not approved for this project: {d['service']} ({d['kind']})",
                d["files"][0], None, "built-in", evidence=", ".join(d["evidence"]),
                why="Data sent to a service the project has not approved has no checked contract (POPIA s21) or "
                    "transfer basis (s72).",
                fix="Remove it, or add it to approved_services in .code-reviewer.yml once the contract is in place.",
                category="data-egress", regulations=["POPIA-20", "POPIA-21", "POPIA-72"]))
    models = p.approved_models
    if models is not None:
        per_file: dict[str, list[tuple[int, str, str]]] = {}
        for f in iter_files(root, CODE_ONLY):
            r = rel(root, f)
            if "/fixtures/" in f"/{r}" or _is_test(r) or f.name.endswith(("-lock.json", ".lock")) or f.name == PROFILE_NAME:
                continue
            try:
                lines = f.read_text(errors="replace").splitlines()
            except OSError:
                continue
            for n, line in enumerate(lines, 1):
                for m in MODEL_ID.finditer(line):
                    model = m.group(1)
                    bare = model.split("/")[-1]
                    if DOMAIN_LIKE.search(model) or NOT_A_MODEL.search(model) or \
                            any(_norm(bare) == _norm(a) for a in models):
                        continue
                    if model not in {x[1] for x in per_file.get(r, [])}:
                        per_file.setdefault(r, []).append((n, model, line.strip()))
        # One finding per model, listing every place it appears: the decision is "is this model allowed?",
        # and that is made once, not once per file.
        per_model: dict[str, list[tuple[str, int]]] = {}
        for r, hits in per_file.items():
            for n, model, _ in hits:
                per_model.setdefault(model.lower(), []).append((r, n))
        for model, places in sorted(per_model.items()):
            out.append(Finding(
                "PROFILE-UNAPPROVED-MODEL", Severity.HIGH,
                f"AI model not approved for this project: {model}"
                + (f" (named in {len(places)} places)" if len(places) > 1 else ""),
                places[0][0], places[0][1], "built-in",
                evidence="; ".join(f"{r}:{n}" for r, n in places[:6]) + (" ..." if len(places) > 6 else ""),
                why=f"The project profile allows only {', '.join(models)}. Code that names another model "
                    "can send prompts to it, often through a different provider.",
                fix="Use an approved model, or add the models that should be allowed to ai.approved_models with the "
                    "owner's sign-off.",
                category="ai-provider", regulations=["ISO42001-A.10.3", "POPIA-21"]))
    return out

