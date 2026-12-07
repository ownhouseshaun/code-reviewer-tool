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
    Practice("Database", "Database queries use placeholders for values (directly or through an ORM), which prevents "
             "SQL injection.",
             "Use placeholders ($1, ?, %s) for every value in SQL queries.",
             # Python, JS and Go (db.QueryRowContext(ctx, "... $1", id)) calls, or an ORM that writes the SQL itself.
             r"""(?i)\b(execute|executemany|exec|query|queryrow)(context)?\(\s*(?:[\w.]+(?:\(\))?\s*,\s*)?f?["'`]"""
             r"""[^"'`]*(\$\d|\?|%s|:\w+|@\w+)[^"'`]*["'`]\s*,|"""
             r"""from django\.db import models|from sqlalchemy|import sqlalchemy|@prisma/client|drizzle-orm|"""
             r"""\bsequelize\b|\btypeorm\b|gorm\.io/gorm""", "db"),
    Practice("Login checks", "Routes are protected by login middleware.",
             "Put every non-public route behind authentication middleware, applied at the router level.",
             r"(require(Auth|Admin|Session|Role|Login|User|Staff)\w*|isAuthenticated|authenticate|login_required|"
             r"Depends\([\w.]*(get_current_user|current_user|require_\w+)|@jwt_required|passport\.authenticate|"
             r"verifyToken|getServerSession|LoginRequiredMixin|IsAuthenticated|withAuth\(|authMiddleware)", "web"),
    Practice("Secrets", "Secrets are read from the environment or a secret store, not written in the code.",
             "Read keys and passwords from environment variables or a secret store.",
             r"(os\.environ|os\.getenv|os\.Getenv|os\.LookupEnv|process\.env\.|import\.meta\.env\.|System\.getenv|"
             r"Environment\.GetEnvironmentVariable|ENV\.fetch|SecretManager|get_secret)", "always"),
    Practice("Rate limiting", "Requests are rate-limited, which slows down password guessing and abuse.",
             "Add rate limiting, at least on login, password reset and AI endpoints.",
             r"(express-rate-limit|rateLimit\(|slowapi|flask[_-]limiter|django-ratelimit|RateLimiter|throttle|"
             r"rate\.NewLimiter|golang\.org/x/time/rate|tollbooth|httprate)", "web"),
    Practice("Security headers", "Security headers are set (e.g. helmet, Talisman, CSP).",
             "Set security headers (helmet for Express, Talisman for Flask): CSP, HSTS, X-Frame-Options.",
             r"(helmet\(|flask[_-]talisman|Content-Security-Policy|SECURE_HSTS_SECONDS|secure-headers)", "web"),
    Practice("Input validation", "Incoming data is checked against a defined structure (a schema, form, serializer or "
             "typed struct) before it is used.",
             "Validate request bodies against a schema (pydantic, zod, joi, Django forms or a typed struct) before "
             "using them.",
             r"(from pydantic|import pydantic|\bzod\b|from ['\"]zod|\bjoi\b|express-validator|marshmallow|cerberus|yup\b|"
             r"serializers\.\w*Serializer\b|forms\.(Model)?Form\b|go-playground/validator|ozzo-validation|"
             r"json\.NewDecoder\(.+?\)\.Decode\(&)", "web"),
    Practice("Output escaping", "Untrusted text is escaped or sanitised before it is shown as HTML.",
             "Escape untrusted text before rendering HTML (html.escape, DOMPurify).",
             r"__ESCAPING__", "frontend"),
    Practice("AI call logging", "AI calls are logged (model, usage or response IDs), which supports ISO/IEC 42001 A.6.2.8 and EU AI Act Art 12.",
             "Log every AI call: model, provider, time, user, token usage and outcome (ISO/IEC 42001 A.6.2.8, EU AI Act Art 12).",
             r"(usage\.(input|output)_tokens|usage\.prompt_tokens|log_inference|ai_call_log|llm_log|"
             r"\b(response|reply|resp|message|completion|result)\.(model|usage)\b)", "ai"),
    Practice("AI refusals", "The code handles the AI declining a request (stop_reason refusal).",
             "Handle stop_reason == 'refusal' so a declined AI request is shown as such, not as an empty answer.",
             r"""stop_reason\s*===?\s*["']refusal""", "ai"),
    Practice("Automated tests", "The project has automated tests.",
             "Add automated tests, starting with login, permissions and the riskiest data paths.",
             r"__TESTS__", "always"),
    Practice("Dependency lock", "Dependency versions are locked, so every install gets the same, checkable versions.",
             "Commit a lock file (package-lock.json, poetry.lock, uv.lock, go.sum) or pin exact versions.",
             r"__LOCKFILE__", "always"),
    Practice("Secret hygiene", ".gitignore keeps .env files out of the repository.",
             "Add .env and .env.* to .gitignore.",
             r"__GITIGNORE_ENV__", "always"),
    Practice("Container user", "Containers run as a non-root user.",
             "Add a non-root USER to each Dockerfile.",
             r"(?m)^\s*USER\s+(?!root\b|0\b)\S+", "container"),
    Practice("Environments", "Development, test and production are told apart in configuration (ISO 27001 A.8.31).",
             "Add an environment setting (e.g. APP_ENV) and keep development, test and production configuration and "
             "data separate (ISO 27001 A.8.31). Unknown environments should be treated as production.",
             r"(APP_ENV|NODE_ENV|ENVIRONMENT|FLASK_ENV|DJANGO_SETTINGS_MODULE|RAILS_ENV|ASPNETCORE_ENVIRONMENT)", "web"),
    Practice("Security logging", "Security events such as failed logins or admin actions are logged (ISO 27001 A.8.15).",
             "Log security events: failed and successful logins, permission changes, user administration, with time, "
             "user and source address (ISO 27001 A.8.15). Keep the log append-only.",
             r"(?i)(audit_?log|log_activity|security_event|login[ _-]?fail(ed|ure)?\b|failed[_ ]login|auth_failure|"
             r"logAudit|auditLog|getLogger\(\s*[\"'][\w.]*security)", "login"),
    Practice("Change records", "Changes are recorded (changelog or release notes) (ISO 27001 A.8.32, ISO 9001 8.5.6).",
             "Keep a changelog or release notes so every change to production can be traced (ISO 27001 A.8.32, "
             "ISO 9001 8.5.6).", r"__CHANGELOG__", "always"),
    Practice("Documentation", "The project documents how to build, run and configure it (ISO 9001 7.5).",
             "Add a README covering purpose, set-up, configuration and how to run the tests (ISO 9001 7.5).",
             r"__README__", "always"),
    Practice("CI checks", "Checks run automatically on every change (CI pipeline found).",
             "Run tests and this review automatically on every change (CI pipeline).",
             r"__CI__", "always"),
]

# Explicit escaping, and the ways of switching off a framework's own escaping (React, Django, Jinja, Go templates).
ESCAPERS = re.compile(r"(html\.escape|DOMPurify|bleach\.clean|markupsafe\.escape|sanitize-html)")
ESCAPE_BYPASS = re.compile(r"(dangerouslySetInnerHTML|\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|v-html|"
                           r"\|\s*safe\b|mark_safe\(|unsafe_allow_html\s*=\s*True|Markup\(|template\.HTML\()")

RELEVANCE = {
    "web": r"(app\.(get|post|put|delete|use)\(|@app\.(route|get|post)|express\(\)|FastAPI\(|Flask\(|router\.|st\.set_page_config|streamlit|"
           r"from ['\"]next/server['\"]|export (async )?function (GET|POST|PUT|PATCH|DELETE)\b|new Hono\(|fastify\(|Fastify\(|"
           r"django\.urls|urlpatterns|\.HandleFunc\(|http\.ListenAndServe|gin\.Default\(|echo\.New\(|chi\.NewRouter\()",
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
                                                 "uv.lock", "Pipfile.lock", "go.sum", "Cargo.lock", "Gemfile.lock",
                                                 "composer.lock", "packages.lock.json", "bun.lockb") for n in
                                (rel(root, p) for p in iter_files(root))) or
                            any(Path(n).name.startswith("requirements") and any("==" in l for l in t.splitlines()) and
                                all("==" in l or not l.strip() or l.strip().startswith(("#", "-"))
                                    for l in t.splitlines()) for n, t in texts.items()),
            "__TESTS__": any(re.search(r"(^|/)(tests?|__tests__|spec)/.+\.\w+$|(^|/)test_[^/]+\.py$|_test\.\w+$|"
                                       r"\.(test|spec)\.\w+$", rel(root, p)) for p in iter_files(root, CODE)
                             if "/fixtures/" not in f"/{rel(root, p)}"),
            "__GITIGNORE_ENV__": bool(re.search(r"(?m)^\s*\.env\b", texts.get(".gitignore", ""))),
            "__CHANGELOG__": any((root / n).exists() for n in ("CHANGELOG.md", "CHANGELOG", "CHANGES.md", "HISTORY.md",
                                                              "RELEASE_NOTES.md", "CHANGELOG.rst")),
            "__README__": any((root / n).exists() and (root / n).stat().st_size > 200
                              for n in ("README.md", "README.rst", "README.txt", "README")),
            "__CI__": any((root / c).exists() for c in (".github/workflows", "bitbucket-pipelines.yml",
                                                        ".gitlab-ci.yml", "Jenkinsfile", ".circleci")),
        }
        escaper = next((n for n, t in texts.items() if ESCAPERS.search(t)), "")
        react = next((n for n in texts if n.endswith((".tsx", ".jsx"))), "")
        bypass = next((n for n, t in texts.items() if ESCAPE_BYPASS.search(t)), "")
        special["__ESCAPING__"] = bool(escaper or (react and not bypass))
        details = {} if escaper or not special["__ESCAPING__"] else {
            "Output escaping": "Text is rendered through React, which escapes it, and the code never switches that "
                               "off (no dangerouslySetInnerHTML or innerHTML)."}
        strengths, improvements = [], []
        for pr in PRACTICES:
            if pr.pattern in special:
                hit, where = special[pr.pattern], (escaper or react if pr.pattern == "__ESCAPING__" else "")
            else:
                rx = re.compile(pr.pattern)
                where = next((n for n, t in texts.items() if rx.search(t)), "")
                hit = bool(where)
            if hit:
                strengths.append({"area": pr.area, "detail": details.get(pr.area, pr.found), "where": where})
            elif relevant.get(pr.relevant):
                improvements.append({"area": pr.area, "detail": pr.missing})
        result = ScannerResult(self.name, self.covers, Status.RAN,
                               f"{len(strengths)} good practices found, {len(improvements)} suggested")
        result.strengths, result.improvements = strengths, improvements
        return result
