"""Every route the project exposes and whether it requires a login and, for admin routes, a role (1.D.3).

Protection is often set somewhere other than the route (a Next.js middleware matcher, a FastAPI router's
dependencies), so this reads the project's files and links routes to their protection instead of judging one
file at a time. Each route gets one status: covered by the login middleware, checked in the handler, public by
its name (login, password reset, health ...), or no login check found.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, ScannerResult, Severity, Status
from .base import Scanner, iter_files, rel
from .ownership import ownership_findings

AUTH_CALL = re.compile(
    r"\b(requireSession|requireRole|requireAuth|requireUser|requireAdmin|requireLogin|getServerSession|"
    r"currentUser|getCurrentUser|current_user|get_current_user|verifySession|verifyToken|verify_token|getToken|"
    r"withAuth|isAuthenticated|validateRequest|getSession|ensureLoggedIn|authenticate|auth)\s*\(")
ROLE_CHECK = re.compile(
    r"(requireRole|requireAdmin|require_role|require_admin|admin_required|roles_required|isAdmin|is_admin|hasRole|"
    r"has_role|hasPermission|has_permission|checkPermission|authorize\(|\.role\s*(===|!==|==|!=|\bin\b)|"
    r"\[['\"]role['\"]\]\s*(==|!=|\bin\b)|roles?\.includes\()")
PUBLIC_NAME = re.compile(
    r"(?i)(^|/)(login|logout|signin|sign-in|signout|signup|sign-up|register|password-reset|reset-password|"
    r"forgot(-password)?|callback|oauth|health|healthz|status|webhooks?|public|ping|robots\.txt|favicon\.ico|"
    r"sitemap\.xml)(/|$)")
SENSITIVE_NAME = re.compile(r"(?i)(^|/)(admin|export|internal|debug|backup|secrets?|keys?|approve|approval|grant)(/|$)")
# A helper is a role check only if its own body compares a role (calling another helper is not enough).
ROLE_COMPARE = re.compile(r"(\.role\s*(===|!==|==|!=)|\[['\"]role['\"]\]\s*(==|!=|\bin\b)|\brole\s+(not\s+)?in\b|"
                          r"\.get\(\s*['\"]role['\"]\s*\)\s*(==|!=|not\s+in\b|in\b)|\.Role\s*(==|!=)|"
                          r"roles?\.includes\(|\.includes\([\w.]*\.role\b)")
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
NEXT_METHOD = re.compile(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|"
                         r"export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=")
PY_ROUTE = re.compile(r"^[ \t]*@(\w+)\.(get|post|put|patch|delete|route|api_route)\(\s*['\"]([^'\"]+)['\"]([^\n]*)", re.M)
EXPRESS_ROUTE = re.compile(r"\b(app|router|api|admin)\.(get|post|put|patch|delete|all)\(\s*['\"`]([^'\"`]+)['\"`]"
                           r"\s*,([^\n]*)")
JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs")
GO_ROUTE = re.compile(r"\b(\w+)\.HandleFunc\(\s*\"([^\"]+)\"\s*,\s*([^\n]+?)\)\s*$", re.M)
GO_LOGIN_WRAPPER = re.compile(r"(?i)(require_?(login|auth|user|session|staff|admin|role)|auth|login|session|jwt|protect)")
WEBHOOK = re.compile(r"(?i)(^|/)webhooks?(/|$)")
SIGNATURE_CHECK = re.compile(r"(?i)(hmac|compare_digest|timingSafeEqual|signature|construct_?event|svix|verify_?webhook|"
                             r"x-hub-signature|webhook_?secret)")


def _next_path(parts: list[str]) -> str:
    segs = [p for p in parts if not (p.startswith("(") and p.endswith(")")) and not p.startswith("@")]
    segs = [":" + p.strip("[].") if p.startswith("[") else p for p in segs]
    return "/" + "/".join(segs) if segs else "/"


def _matcher_regex(m: str) -> re.Pattern:
    """A Next.js matcher (path-to-regexp style, or a raw regex group) as a Python regex."""
    if "(" in m:
        return re.compile("^" + m + "$")
    out = re.escape(m)
    out = re.sub(r"/:\w+\\\*", "(?:/.*)?", out)
    out = re.sub(r"/:\w+\\\+", "(?:/.+)", out)
    out = re.sub(r"/:\w+\\\?", "(?:/[^/]+)?", out)
    out = re.sub(r":\w+", "[^/]+", out)
    return re.compile("^" + out + "$")


def summarise(routes: list[dict]) -> str:
    if not routes:
        return "no routes recognised"
    counts = {s: sum(1 for x in routes if x["login"] == s) for s in ("middleware", "in handler", "public by name", "none found")}
    counts["public by name"] += sum(1 for x in routes if x["login"] == "public (marked)")
    return (f"{len(routes)} route(s): {counts['middleware']} covered by login middleware, {counts['in handler']} checked "
            f"in the handler, {counts['public by name']} public by name, {counts['none found']} with no login check found")


class Middleware:
    """The Next.js middleware (middleware.ts, or proxy.ts from Next.js 16): which paths it covers and leaves public."""

    def __init__(self, path: Path, text: str, rel_path: str):
        self.file = rel_path
        self.enforces_login = bool(re.search(r"(?i)(verify|session|token|jwt|auth|401|/login)", text))
        self.checks_role = bool(ROLE_CHECK.search(text))
        block = re.search(r"matcher\s*:\s*(\[[^\]]*\]|['\"][^'\"]+['\"])", text)
        self.matchers = [_matcher_regex(m) for m in re.findall(r"['\"]([^'\"]+)['\"]", block.group(1))] if block else []
        self.matcher_line = text[:block.start()].count("\n") + 1 if block else None
        public = re.search(r"(?:PUBLIC\w*|public\w*|allow\w*)\s*=\s*\[([^\]]*)\]", text)
        self.public = set(re.findall(r"['\"](/[^'\"]*)['\"]", public.group(1))) if public else set()

    def covers(self, url: str) -> bool:
        if url in self.public:
            return False
        return any(r.match(url) for r in self.matchers) if self.matchers else True


class RoutesScanner(Scanner):
    name = "routes"
    covers = ("Every route and whether it requires a login and, for admin routes, a role (Next.js, FastAPI, Flask, "
              "Express, Django, Go net/http), and Django security settings")

    def __init__(self, sensitive_routes: list[str] | None = None, staff_only_routes: list[str] | None = None):
        self.sensitive = [s.strip().rstrip("/") for s in (sensitive_routes or []) if s.strip().strip("/")]
        self.staff_only = [s.strip().rstrip("/") for s in (staff_only_routes or []) if s.strip().strip("/")]

    def scan(self, root: Path) -> ScannerResult:
        files = [p for p in iter_files(root, (*JS_SUFFIXES, ".py", ".go"))]
        texts = {}
        for p in files:
            try:
                texts[p] = p.read_text(errors="replace")
            except OSError:
                pass
        # Role checks often live in a helper in another file (requireStaff in auth.js). Any function whose body
        # compares a role counts as a role check wherever it is called.
        helpers = set()
        for t in texts.values():
            for m in re.finditer(r"(?:function\s+(\w+)\s*\(|const\s+(\w+)\s*=\s*(?:async\s*)?\(|def\s+(\w+)\s*\(|"
                                 r"func\s+(?:\([^)]*\)\s*)?(\w+)\s*\()", t):
                name = m.group(1) or m.group(2) or m.group(3) or m.group(4)
                body = re.split(r"\n(?:export\s+)?(?:async\s+)?(?:function|def|const|func)\s", t[m.end(): m.end() + 600])[0]
                # A helper whose name says it checks rights and which refuses with 403 is a role check too
                # (need_delete_rights: if not user.get("a"): raise HTTPException(403, ...)).
                refuses = re.search(r"(403|Forbidden|PermissionDenied|StatusForbidden|forbidden)", body) and \
                    re.search(r"(?i)(admin|role|rights?|permission|staff|privilege|superuser)", name)
                if name not in HTTP_METHODS and (ROLE_COMPARE.search(body) or refuses):
                    helpers.add(name)
        self.role_re = re.compile(ROLE_CHECK.pattern + (r"|\b(" + "|".join(map(re.escape, sorted(helpers))) + r")\b"
                                                        if helpers else ""))
        middleware = None
        for p, t in texts.items():
            r = rel(root, p)
            if re.fullmatch(r"(src/)?(middleware|proxy)\.(ts|js|mjs)", r):
                middleware = Middleware(p, t, r)
        routes: list[dict] = []
        django_findings: list[Finding] = []
        if any(re.search(r"^(urlpatterns|INSTALLED_APPS)\s*=", t, re.M) for p, t in texts.items() if p.suffix == ".py"):
            from .django_routes import django_routes
            d_routes, django_findings = django_routes(root, texts, self.role_re)
            routes += d_routes
        for p, t in texts.items():
            r = rel(root, p)
            routes += self._next_routes(r, t, middleware)
            if p.suffix == ".py":
                routes += self._python_routes(r, t)
            elif p.suffix == ".go":
                routes += self._go_routes(r, t, texts)
            elif p.suffix in JS_SUFFIXES:
                routes += self._express_routes(r, t)
        findings = self._findings(routes, middleware) + django_findings + ownership_findings(routes)
        for x in routes:
            x.pop("_body", None)   # used for the checks only; not part of the route table
        result = ScannerResult(self.name, self.covers, Status.RAN, summarise(routes), findings)
        result.routes = sorted(routes, key=lambda x: (x["path"], x["method"]))
        return result

    def _next_routes(self, r: str, text: str, mw: Middleware | None) -> list[dict]:
        m = re.match(r"(?:src/)?app/(.*?)(?:^|/)?route\.(ts|js|tsx|jsx|mjs)$", r)
        if not m:
            return []
        url = _next_path([p for p in m.group(1).split("/") if p])
        out = []
        starts = [(mm.start(), mm.group(1) or mm.group(2)) for mm in NEXT_METHOD.finditer(text)]
        for i, (pos, method) in enumerate(starts):
            body = text[pos: starts[i + 1][0] if i + 1 < len(starts) else len(text)]
            line = text[:pos].count("\n") + 1
            if mw and mw.enforces_login and mw.covers(url):
                login = "middleware"
            elif AUTH_CALL.search(body):
                login = "in handler"
            elif PUBLIC_NAME.search(url):
                login = "public by name"
            else:
                login = "none found"
            role = bool(self.role_re.search(body)) or (login == "middleware" and mw.checks_role)
            out.append({"framework": "Next.js", "method": method, "path": url, "file": r, "line": line,
                        "login": login, "role": role, "signed": bool(SIGNATURE_CHECK.search(body)), "_body": body})
        return out

    def _python_routes(self, r: str, text: str) -> list[dict]:
        router_protected = bool(re.search(r"(APIRouter|FastAPI)\([^)]*dependencies\s*=\s*\[[^\]]*Depends\(", text))
        # A FastAPI/Starlette HTTP middleware that sends anyone not logged in to the login page covers every route
        # in the app except the paths it lists as open (request.url.path not in ("/login", "/healthz")).
        app_mw, app_public = False, set()
        mw = re.search(r"@\w+\.middleware\(\s*['\"]http['\"]\s*\)", text)
        if mw:
            mw_body = re.split(r"\n[ \t]*@\w+\.(?:get|post|put|patch|delete|route)\(", text[mw.end(): mw.end() + 3000])[0]
            app_mw = bool(re.search(r"(?i)(current\w*\(|session|token|/login|401|403|unauthori)", mw_body))
            for group in re.findall(r"url\.path\s+(?:not\s+)?in\s*[(\[{]([^)\]}]*)[)\]}]", mw_body):
                app_public |= set(re.findall(r"['\"](/[^'\"]*)['\"]", group))
        before_request = bool(re.search(r"@\w+\.before_request[\s\S]{0,400}?" + AUTH_CALL.pattern, text))
        out = []
        matches = list(PY_ROUTE.finditer(text))
        for i, m in enumerate(matches):
            body = text[m.start(): matches[i + 1].start() if i + 1 < len(matches) else len(text)]
            method = m.group(2).upper() if m.group(2) not in ("route", "api_route") else (
                ",".join(re.findall(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]", m.group(4))) or "GET")
            signature = body.split(":\n", 1)[0]
            if app_mw and m.group(3) not in app_public:
                login = "middleware"
            elif router_protected or before_request or re.search(r"Depends\(\s*[\w.]*(user|auth|login|current|admin|role)",
                                                              signature, re.I) \
                    or re.search(r"@(login_required|jwt_required|auth_required|requires_auth)", body):
                login = "in handler"
            elif AUTH_CALL.search(body):
                login = "in handler"
            elif PUBLIC_NAME.search(m.group(3)):
                login = "public by name"
            else:
                login = "none found"
            out.append({"framework": "FastAPI/Flask", "method": method, "path": m.group(3), "file": r,
                        "line": text[:m.start()].count("\n") + 1, "login": login, "role": bool(self.role_re.search(body)),
                        "signed": bool(SIGNATURE_CHECK.search(body)), "_body": body})
        return out

    def _go_routes(self, r: str, text: str, texts: dict) -> list[dict]:
        """net/http: mux.HandleFunc("GET /path", a.requireLogin(a.handler)). Login and role come from the wrapping
        middleware's name, or from a login check in the handler whose error is acted on (user, _ := ... is not)."""
        out = []
        go_src = "\n".join(t for p, t in texts.items() if p.suffix == ".go")
        for m in GO_ROUTE.finditer(text):
            pattern, expr = m.group(2), m.group(3)
            parts = pattern.split()
            method, url = (parts[0], parts[1]) if len(parts) == 2 else ("ANY", parts[0])
            wrappers = re.findall(r"(\w+)\s*\(", expr)
            handler = (re.findall(r"(\w+)\s*\)*\s*$", expr) or [""])[0]
            body = ""
            hm = re.search(rf"func\s+(?:\([^)]*\)\s*)?{re.escape(handler)}\s*\([^)]*\)\s*\{{", go_src) if handler else None
            if hm:
                body = re.split(r"\n}\n", go_src[hm.end():], maxsplit=1)[0]
            if any(GO_LOGIN_WRAPPER.search(w) for w in wrappers):
                login = "middleware"
            elif re.search(r"\berr\s*:?=\s*[\w.]*(current_?user|auth|session|verify|parse_?token)\w*\(", body, re.I) \
                    and re.search(r"if\s+[^{]*err\s*!=\s*nil", body):
                login = "in handler"
            elif PUBLIC_NAME.search(url):
                login = "public by name"
            else:
                login = "none found"
            role = any(self.role_re.search(w + "(") for w in wrappers) or bool(self.role_re.search(body))
            out.append({"framework": "Go net/http", "method": method, "path": url, "file": r,
                        "line": text[:m.start()].count("\n") + 1, "login": login, "role": role,
                        "signed": bool(SIGNATURE_CHECK.search(body)), "_body": body})
        return out

    def _express_routes(self, r: str, text: str) -> list[dict]:
        global_auth = bool(re.search(r"\b(app|router)\.use\(\s*(\w*(auth|Auth|login|session|jwt)\w*)", text))
        out = []
        for m in EXPRESS_ROUTE.finditer(text):
            args = m.group(4)
            before_handler = re.split(r"(async\s*)?(\(|function)", args, maxsplit=1)[0]
            if global_auth or AUTH_CALL.search(before_handler + "(") or re.search(
                    r"(?i)\b\w*(auth|login|session|admin|role)\w*\b", before_handler):
                login = "middleware"
            elif PUBLIC_NAME.search(m.group(3)):
                login = "public by name"
            else:
                login = "none found"
            out.append({"framework": "Express", "method": m.group(2).upper(), "path": m.group(3), "file": r,
                        "line": text[:m.start()].count("\n") + 1, "login": login,
                        "role": bool(self.role_re.search(before_handler))})
        return out

    def _is_sensitive(self, url: str) -> tuple[bool, bool]:
        """(needs a role: admin-type by name or staff-only in the profile; listed in the profile: critical)."""
        norm = url.rstrip("/") or "/"
        staff = any(norm == s or norm.startswith(s + "/") for s in self.staff_only)
        by_profile = staff or any(norm == s or norm.startswith(s + "/") for s in self.sensitive)
        return bool(SENSITIVE_NAME.search(url)) or staff, by_profile

    def _findings(self, routes: list[dict], mw: Middleware | None) -> list[Finding]:
        out = []
        api = [x for x in routes if x["framework"] == "Next.js" and x["path"].startswith("/api/")]
        if mw and mw.matchers and api and not any(x["login"] == "middleware" for x in api):
            out.append(Finding(
                "ROUTE-MIDDLEWARE-SKIPS-API", Severity.HIGH,
                f"The login middleware does not cover the API: {len(api)} API route(s) must each check login themselves",
                mw.file, mw.matcher_line, "built-in", evidence="matcher leaves out /api",
                why="One handler that forgets its own check, or checks it the wrong way, is open to everyone. A "
                    "middleware that covers every route except the explicitly public ones fails safe instead.",
                fix="Widen the matcher to every route (for example '/((?!_next/static|_next/image|favicon.ico).*)') "
                    "and list the public paths (login, password reset) in the middleware.",
                category="authorization", regulations=["POPIA-19", "ISO27001-A.8.3"]))
        for x in routes:
            admin_type, by_profile = self._is_sensitive(x["path"])
            where = f"{x['method']} {x['path']}"
            if x["login"] == "none found" and x["framework"] not in ("Express", "Django REST framework"):
                # Express: the Semgrep route rules; REST framework: the settings check reports the API default
                out.append(Finding(
                    "ROUTE-NO-LOGIN", Severity.BLOCKER if admin_type or by_profile else Severity.HIGH,
                    f"Route has no login check: {where}", x["file"], x["line"], "built-in", evidence=where,
                    why="Nothing in the route, its router or the middleware requires a login, so anyone who can "
                        "reach the server can call it. If it is meant to be public, its name does not say so.",
                    fix="Require a login (middleware, a router dependency or a check at the top of the handler); if "
                        "it must be public, keep it read-only and rate-limited, and say so in the profile notes.",
                    category="authorization", regulations=["POPIA-19", "ISO27001-A.8.3"]))
            elif WEBHOOK.search(x["path"]) and x["login"] == "public by name" and x.get("signed") is False:
                out.append(Finding(
                    "ROUTE-WEBHOOK-NO-SIGNATURE", Severity.HIGH, f"Webhook does not check the sender's signature: {where}",
                    x["file"], x["line"], "built-in", evidence=where,
                    why="A webhook has to be open to the internet, so the signature is the only proof the request came "
                        "from the real service. Without it anyone can send fake events (payments, emails, orders), "
                        "and their content is acted on.",
                    fix="Verify the provider's signature header with the shared secret (hmac.compare_digest) before "
                        "reading the body, and reject anything that does not match.",
                    category="authentication", regulations=["POPIA-19", "ISO27001-A.8.5"]))
            elif admin_type and x["login"] in ("middleware", "in handler") and not x["role"]:
                out.append(Finding(
                    "ROUTE-NO-ROLE-CHECK", Severity.BLOCKER if by_profile else Severity.HIGH,
                    f"Route for staff or admins checks the login but not the role: {where}", x["file"], x["line"],
                    "built-in", evidence=where,
                    why="Any logged-in user, including an ordinary employee or customer, can call it." +
                        (" The project profile lists this route as sensitive or staff-only." if by_profile else ""),
                    fix="Check the caller's role (requireRole('admin'), a role dependency) before doing anything.",
                    category="authorization", regulations=["POPIA-19", "ISO27001-A.8.2", "ISO27001-A.8.3"]))
        return out
