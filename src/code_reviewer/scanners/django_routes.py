"""Django: routes from urls.py linked to their views' protection, and the security settings in settings.py."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, Severity
from .base import rel

URL = re.compile(r"\b(re_)?path\(\s*r?['\"]([^'\"]*)['\"]\s*,\s*(include\([^)]*\)|admin\.site\.urls|[\w.]+(?:\.as_view\(\))?)")
LOGIN_DECORATORS = re.compile(r"@(login_required|permission_required|user_passes_test|staff_member_required|"
                              r"superuser_required|method_decorator\(\s*login_required)")
ROLE_DECORATORS = re.compile(r"@(permission_required|user_passes_test|staff_member_required|superuser_required)")
LOGIN_MIXINS = re.compile(r"(LoginRequiredMixin|PermissionRequiredMixin|UserPassesTestMixin|AccessMixin)")
ROLE_MIXINS = re.compile(r"(PermissionRequiredMixin|UserPassesTestMixin)")


def _definitions(texts: dict[Path, str]) -> dict[str, tuple[Path, int, str, str]]:
    """name -> (file, line, decorators-and-signature, body) for every top-level function and class."""
    out = {}
    for p, t in texts.items():
        if p.suffix != ".py":
            continue
        for m in re.finditer(r"^((?:@[^\n]*\n)*)(def|class)\s+(\w+)([^\n]*)\n", t, re.M):
            start = m.end()
            nxt = re.search(r"^(?:@|def |class )", t[start:], re.M)
            body = t[start: start + nxt.start()] if nxt else t[start:]
            out.setdefault(m.group(3), (p, t[:m.start()].count("\n") + m.group(1).count("\n") + 1, m.group(1) + m.group(4), body))
    return out


def django_routes(root: Path, texts: dict[Path, str], role_re: re.Pattern) -> tuple[list[dict], list[Finding]]:
    settings = {p: t for p, t in texts.items() if p.suffix == ".py" and re.search(r"^INSTALLED_APPS\s*=", t, re.M)}
    settings_text = "\n".join(settings.values())
    global_login = "LoginRequiredMiddleware" in settings_text
    drf_default = re.search(r"DEFAULT_PERMISSION_CLASSES[\"']?\s*:\s*[\[(]([^\])]*)", settings_text)
    drf_open = (bool(re.search(r"['\"]rest_framework['\"]", settings_text))
                and (not drf_default or "AllowAny" in drf_default.group(1)))
    defs = _definitions(texts)
    routes = []
    for p, t in texts.items():
        if p.suffix != ".py" or not re.search(r"^urlpatterns\s*=", t, re.M):
            continue
        for m in URL.finditer(t):
            raw, target = m.group(2), m.group(3)
            url = "/" + re.sub(r"<(?:\w+:)?(\w+)>", r":\1", raw).lstrip("^").rstrip("$")
            line = t[:m.start()].count("\n") + 1
            row = {"framework": "Django", "method": "ANY", "path": url, "file": rel(root, p), "line": line}
            if target == "admin.site.urls":
                routes.append({**row, "login": "in handler", "role": True})   # the Django admin requires staff
                continue
            if target.startswith("include("):
                if "router" in target:
                    routes.append({**row, "framework": "Django REST framework",
                                   "login": "none found" if drf_open else "middleware", "role": False})
                continue
            name = target.split(".")[-1].replace("as_view()", "").rstrip(".") or target
            if target.endswith(".as_view()"):
                name = target.split(".")[-2]
            d = defs.get(name)
            head, body = (d[2], d[3]) if d else ("", "")
            if "login_not_required" in head:
                login = "public (marked)"
            elif global_login:
                login = "middleware"
            elif LOGIN_DECORATORS.search(head) or LOGIN_MIXINS.search(head) or "request.user.is_authenticated" in body:
                login = "in handler"
            elif re.search(r"(?i)(^|/)(login|logout|signin|signup|register|password|reset|health|healthz|status|webhooks?|public)(/|$)", url):
                login = "public by name"
            else:
                login = "none found"
            role = bool(ROLE_DECORATORS.search(head) or ROLE_MIXINS.search(head) or role_re.search(body)
                        or re.search(r"\.has_perm\(|\.is_staff\b|\.is_superuser\b", body))
            if d:
                row.update(file=rel(root, d[0]), line=d[1])
            routes.append({**row, "login": login, "role": role, "_body": head + "\n" + body})
    return routes, _settings_findings(root, settings, drf_open, bool(drf_default))


def _line(text: str, pattern: str) -> int | None:
    m = re.search(pattern, text, re.M)
    return text[:m.start()].count("\n") + 1 if m else None


def _settings_findings(root: Path, settings: dict[Path, str], drf_open: bool, drf_explicit: bool) -> list[Finding]:
    out = []
    for p, t in settings.items():
        f = rel(root, p)

        def add(rule, sev, title, line, why, fix, category="configuration", regs=("POPIA-19", "ISO27001-A.8.9")):
            out.append(Finding(rule, sev, title, f, line, "built-in", evidence=title, why=why, fix=fix,
                               category=category, regulations=list(regs)))
        line = _line(t, r"^ALLOWED_HOSTS\s*=\s*\[[^\]]*['\"]\*['\"]")
        if line:
            add("DJANGO-ALLOWED-HOSTS-ANY", Severity.MED, "ALLOWED_HOSTS accepts any host name", line,
                "Django builds absolute links (password-reset emails) from the Host header; accepting any host lets an "
                "attacker send users reset links that point to their own site.",
                "List the real host names, read from the environment.")
        line = _line(t, r"^PASSWORD_HASHERS\s*=\s*\[\s*['\"][\w.]*(MD5|SHA1|Unsalted|Crypt)\w*['\"]")
        if line:
            add("DJANGO-WEAK-PASSWORD-HASHER", Severity.HIGH, "Passwords are stored with a fast, weak hash (first hasher)",
                line, "The first hasher in PASSWORD_HASHERS is used for every new password; MD5 or SHA1 can be guessed "
                "billions of times a second, so a leaked user table gives away most passwords.",
                "Put Argon2PasswordHasher (or PBKDF2) first and remove the weak ones.", "cryptography",
                ("POPIA-19", "ISO27001-A.8.24"))
        for name in ("SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"):
            line = _line(t, rf"^{name}\s*=\s*False")
            if line:
                add(f"DJANGO-{name.replace('_', '-')}-OFF", Severity.MED, f"{name} is False: the cookie is sent over "
                    "plain http", line, "Anyone on the same network (public Wi-Fi) can copy the cookie and act as the "
                    "user.", f"Set {name} = True (and serve the site over https only).", "authentication",
                    ("POPIA-19", "ISO27001-A.8.5"))
        line = _line(t, r"^(CORS_ALLOW_ALL_ORIGINS|CORS_ORIGIN_ALLOW_ALL)\s*=\s*True")
        if line:
            add("DJANGO-CORS-ALLOW-ALL", Severity.MED, "CORS allows every origin", line,
                "Any website can call the API from a visitor's browser.", "List the allowed origins in "
                "CORS_ALLOWED_ORIGINS.")
        if drf_open and "rest_framework" in t:
            line = _line(t, r"AllowAny") or _line(t, r"['\"]rest_framework['\"]")
            add("DJANGO-DRF-OPEN-BY-DEFAULT", Severity.BLOCKER if drf_explicit else Severity.HIGH,
                "REST framework lets anyone call the API by default (AllowAny" +
                (")" if drf_explicit else ", because DEFAULT_PERMISSION_CLASSES is not set)"), line,
                "Every API view without its own permission_classes can be called without logging in, including "
                "ones that list, change or delete records.",
                "Set DEFAULT_PERMISSION_CLASSES to IsAuthenticated and open individual views deliberately.",
                "authorization", ("POPIA-19", "ISO27001-A.8.3"))
        line = _line(t, r"^MEDIA_ROOT\s*=.*static")
        if line:
            add("DJANGO-MEDIA-UNDER-STATIC", Severity.HIGH, "Uploads are stored inside the public static folder", line,
                "Files in the static folder are served to anyone without a login check, so uploaded receipts, IDs "
                "or payslips can be downloaded by guessing their names.",
                "Keep MEDIA_ROOT outside the web root and serve files through a view that checks the owner.",
                "authorization", ("POPIA-19", "ISO27001-A.8.3"))
    return out
