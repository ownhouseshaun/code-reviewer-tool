"""What the project does well, and what is worth improving even when the review passes.

A review that only lists problems gives no credit for good practice and no guidance once the problems are
fixed. This scanner looks for protective practices. Each one found is a strength; each one missing where it
matters (a web app with no rate limiting, an AI feature with no call logging) is an improvement. Neither
affects PASS/FAIL.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ..models import ScannerResult, Status
from .base import Scanner, iter_files, rel

CODE = (".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".java", ".cs", ".rb", ".php")
CONFIG = ("package.json", "requirements.txt", "pyproject.toml", "Dockerfile", ".gitignore", ".yml", ".yaml", ".toml")


@dataclass(frozen=True)
class Practice:
    area: str
    found: str                 # wording when present
    missing: str               # improvement wording when absent but relevant
    pattern: str
    relevant: str = "always"   # always | web | login | ai | db | frontend | python | container


PRACTICES = [
    Practice("Passwords", "Passwords are hashed with a slow, salted algorithm (bcrypt, argon2, scrypt or PBKDF2).",
             "Hash passwords with bcrypt or argon2; never store them in plain text or with a fast hash.",
             r"\b(bcrypt|argon2|scrypt|pbkdf2|passlib|werkzeug\.security\.generate_password_hash)", "login"),
    Practice("Database", "Database queries use placeholders for values, which prevents SQL injection.",
             "Use placeholders ($1, ?, %s) for every value in SQL queries.",
             r"""(execute|query)\(\s*[f]?["'`][^"'`]*(\$\d|\?|%s|:\w+)[^"'`]*["'`]\s*,""", "db"),
    Practice("Login checks", "Routes are protected by login middleware.",
             "Put every non-public route behind authentication middleware, applied at the router level.",
             r"(requireAuth|requireAdmin|isAuthenticated|authenticate|login_required|Depends\(get_current_user|"
             r"@jwt_required|passport\.authenticate|verifyToken)", "web"),
    Practice("Secrets", "Secrets are read from the environment or a secret store, not written in the code.",
             "Read keys and passwords from environment variables or a secret store.",
             r"(os\.environ|os\.getenv|process\.env\.|import\.meta\.env\.|SecretManager|get_secret)", "always"),
    Practice("Rate limiting", "Requests are rate-limited, which slows down password guessing and abuse.",
             "Add rate limiting, at least on login, password reset and AI endpoints.",
             r"(express-rate-limit|rateLimit\(|slowapi|flask[_-]limiter|django-ratelimit|RateLimiter|throttle)", "web"),
    Practice("Security headers", "Security headers are set (e.g. helmet, Talisman, CSP).",
             "Set security headers (helmet for Express, Talisman for Flask): CSP, HSTS, X-Frame-Options.",
             r"(helmet\(|flask[_-]talisman|Content-Security-Policy|SECURE_HSTS_SECONDS|secure-headers)", "web"),
    Practice("Input validation", "Incoming data is validated against a schema (pydantic, zod, joi, express-validator).",
             "Validate request bodies against a schema (pydantic, zod, joi) before using them.",
             r"(from pydantic|import pydantic|\bzod\b|from ['\"]zod|\bjoi\b|express-validator|marshmallow|cerberus|yup\b)", "web"),
    Practice("Output escaping", "Untrusted text is escaped or sanitised before it is shown as HTML.",
             "Escape untrusted text before rendering HTML (html.escape, DOMPurify).",
             r"(html\.escape|DOMPurify|bleach\.clean|markupsafe\.escape|sanitize-html)", "frontend"),
    Practice("AI call logging", "AI calls are logged (model, usage or response IDs), which supports ISO 42001 B.6.2.8* and EU AI Act Art 12.",
             "Log every AI call: model, provider, time, user, token usage and outcome (ISO 42001 B.6.2.8*, EU AI Act Art 12).",
             r"(usage\.(input|output)_tokens|usage\.prompt_tokens|log_inference|ai_call_log|llm_log|response\.model\b)", "ai"),
    Practice("AI refusals", "The code handles the AI declining a request (stop_reason refusal).",
             "Handle stop_reason == 'refusal' so a declined AI request is shown as such, not as an empty answer.",
             r"""stop_reason\s*===?\s*["']refusal""", "ai"),
    Practice("Automated tests", "The project has automated tests.",
             "Add automated tests, starting with login, permissions and the riskiest data paths.",
             r"__TESTS__", "always"),
    Practice("Dependency lock", "Dependency versions are locked, so every install gets the same, checkable versions.",
             "Commit a lock file (package-lock.json, poetry.lock, uv.lock) or pin exact versions.",
             r"__LOCKFILE__", "always"),
    Practice("Secret hygiene", ".gitignore keeps .env files out of the repository.",
             "Add .env and .env.* to .gitignore.",
             r"__GITIGNORE_ENV__", "always"),
    Practice("Container user", "Containers run as a non-root user.",
             "Add a non-root USER to each Dockerfile.",
             r"(?m)^\s*USER\s+(?!root\b|0\b)\S+", "container"),
    Practice("CI checks", "Checks run automatically on every change (CI pipeline found).",
             "Run tests and this review automatically on every change (CI pipeline).",
             r"__CI__", "always"),
]

RELEVANCE = {
    "web": r"(app\.(get|post|put|delete|use)\(|@app\.(route|get|post)|express\(\)|FastAPI\(|Flask\(|router\.|st\.set_page_config|streamlit)",
    "login": r"(?i)(password|login|sign[_-]?in|authenticate)",
    "ai": r"(anthropic|openai|openrouter|messages\.create|chat\.completions|generativeai|groq)",
    "db": r"(?i)(\.execute\(|\.query\(|cursor\(|SELECT\s|INSERT\s+INTO|psycopg|sqlite3|pg\.Pool|new Pool\(|mysql)",
    "frontend": r"(\.tsx?$|\.jsx?$|unsafe_allow_html|render_template|innerHTML|<html)",
    "python": r"\.py$",
    "container": r"__HAS_DOCKERFILE__",
}


class StrengthsScanner(Scanner):
    name = "strengths"
    covers = "Protective practices the project already follows, and ones worth adding"

    def scan(self, root: Path) -> ScannerResult:
        files = [p for p in iter_files(root) if (p.suffix in CODE or p.name in CONFIG or p.suffix in CONFIG)
                 and "/fixtures/" not in f"/{rel(root, p)}"]
        texts: dict[str, str] = {}
        for p in files:
            try:
                texts[rel(root, p)] = p.read_text(errors="replace")
            except OSError:
                pass
        corpus = "\n".join(texts.values())
        names = "\n".join(texts)
        relevant = {k: bool(re.search(v, corpus) or re.search(v, names)) for k, v in RELEVANCE.items()}
        relevant["always"] = True
        relevant["container"] = any(Path(n).name.startswith("Dockerfile") for n in texts)

        special = {
            "__LOCKFILE__": any(Path(n).name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
                                                 "uv.lock", "Pipfile.lock") for n in
                                (rel(root, p) for p in iter_files(root))) or
                            any(Path(n).name.startswith("requirements") and any("==" in l for l in t.splitlines()) and
                                all("==" in l or not l.strip() or l.strip().startswith(("#", "-"))
                                    for l in t.splitlines()) for n, t in texts.items()),
            "__TESTS__": any(re.search(r"(^|/)(tests?|__tests__|spec)/.+\.\w+$|(^|/)test_[^/]+\.py$|_test\.\w+$|"
                                       r"\.(test|spec)\.\w+$", rel(root, p)) for p in iter_files(root, CODE)
                             if "/fixtures/" not in f"/{rel(root, p)}"),
            "__GITIGNORE_ENV__": bool(re.search(r"(?m)^\s*\.env\b", texts.get(".gitignore", ""))),
            "__CI__": any((root / c).exists() for c in (".github/workflows", "bitbucket-pipelines.yml",
                                                        ".gitlab-ci.yml", "Jenkinsfile", ".circleci")),
        }
        strengths, improvements = [], []
        for pr in PRACTICES:
            if pr.pattern in special:
                hit, where = special[pr.pattern], ""
            else:
                rx = re.compile(pr.pattern)
                where = next((n for n, t in texts.items() if rx.search(t)), "")
                hit = bool(where)
            if hit:
                strengths.append({"area": pr.area, "detail": pr.found, "where": where})
            elif relevant.get(pr.relevant):
                improvements.append({"area": pr.area, "detail": pr.missing})
        result = ScannerResult(self.name, self.covers, Status.RAN,
                               f"{len(strengths)} good practices found, {len(improvements)} suggested")
        result.strengths, result.improvements = strengths, improvements
        return result
