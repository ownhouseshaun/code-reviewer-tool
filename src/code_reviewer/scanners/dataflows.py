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
    (r"sendgrid|mailgun|postmarkapp|resend\.com|smtp\.", "Email service", "Messaging"),
    (r"twilio|clickatell", "SMS service", "Messaging"),
    (r"stripe|payfast|paystack|peach", "Payment provider", "Payments"),
    (r"sentry", "Sentry", "Telemetry"),
    (r"posthog|mixpanel|segment|amplitude|hotjar|fullstory|logrocket|google-analytics|googletagmanager|clarity\.ms", "Analytics", "Telemetry"),
    (r"datadog|newrelic", "Monitoring SaaS", "Telemetry"),
]
# Hosts that are documentation, schemas or placeholders, not data destinations.
IGNORE_HOST = re.compile(r"(^|\.)(example\.(com|org|net)|w3\.org|schema\.org|json-schema\.org|schemastore\.org|"
                         r"mozilla\.org|python\.org|npmjs\.(com|org)|pypi\.org|readthedocs\.io|"
                         r"github\.com|githubusercontent\.com|shields\.io|creativecommons\.org|apache\.org|"
                         r"opensource\.org|semver\.org|ietf\.org|wikipedia\.org|fonts\.googleapis\.com|fonts\.gstatic\.com|"
                         r"cdnjs\.cloudflare\.com|unpkg\.com|jsdelivr\.net|localhost)$", re.I)
PY_IMPORT = re.compile(r"^\s*(?:import|from)\s+([a-zA-Z0-9_.]+)", re.M)
JS_IMPORT = re.compile(r"""(?:from\s+|require\()\s*['"]([@a-zA-Z0-9_./-]+)['"]""")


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

    def scan(self, root: Path) -> ScannerResult:
        dest: dict[str, dict] = {}

        def add(key: str, service: str, kind: str, evidence: str, where: str):
            d = dest.setdefault(key, {"service": service or key, "kind": kind, "evidence": set(), "files": set()})
            d["evidence"].add(evidence)
            d["files"].add(where)

        for p in iter_files(root, TEXT_SUFFIXES):
            r = rel(root, p)
            if "/fixtures/" in f"/{r}" or p.name.endswith((".lock", "-lock.json")):
                continue
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            for host in {m.group(1).lower() for m in URL.finditer(text)}:
                if IGNORE_HOST.search(host) or _is_internal(host):
                    continue
                service, kind = _classify(host)
                add(service or host, service, kind, host, r)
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
                category="data-egress", regulations=["POPIA-21", "POPIA-72", "ISO-B.10.3"]))
        broker = next((d for d in ai if "broker" in d["service"].lower()), None)
        if broker:
            findings.append(Finding(
                "DATA-AI-BROKER", Severity.MED, f"AI calls go through a broker: {broker['service']}",
                broker["files"][0], None, "built-in", evidence=", ".join(broker["evidence"]),
                why="A broker is an extra company in the path that sees every prompt and chooses which model "
                    "provider receives it. That is an extra operator (POPIA s21) and an unknown transfer (s72).",
                fix="Call the approved provider directly, or record the broker and its sub-processors in the register.",
                category="ai-provider", regulations=["POPIA-21", "POPIA-72", "ISO-B.10.3"]))
        result = ScannerResult(self.name, self.covers, Status.RAN,
                               f"{len(inventory)} outside service(s) found", findings)
        result.inventory = inventory
        return result
