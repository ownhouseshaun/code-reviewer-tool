"""Remove secrets and personal information before any code leaves the machine.

Everything sent to the AI passes through `redact()`. It replaces values with typed placeholders such as
[REDACTED:EMAIL] so the model still understands the code's shape. It errs towards removing too much.
"""

from __future__ import annotations

import re

# Order matters: specific patterns before generic ones.
PATTERNS: list[tuple[str, re.Pattern]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("AWS_KEY", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("API_KEY", re.compile(r"\b(sk-(?:ant-|or-|proj-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{30,}|xox[abpr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})")),
    ("URL_CREDENTIALS", re.compile(r"(?<=://)[^/\s:@'\"]+:[^/\s@'\"]+(?=@)")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SA_ID", re.compile(r"(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{4}[01][89]\d(?!\d)")),
    ("PHONE", re.compile(r"(?<![\w])(?:\+27|0)[\s-]?[1-9]\d[\s-]?\d{3}[\s-]?\d{4}(?!\d)")),
    ("CARD", re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")),
    ("IP", re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")),
]
# Assignments whose value is a secret by name: password = "...", "apiKey": "...".
SECRET_ASSIGN = re.compile(
    r"""(?ix)(\b[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|
    client[_-]?secret|auth|credential|conn(?:ection)?[_-]?string|database_url|dsn)[\w.-]*\b["']?\s*[:=]\s*)
    (["'`])([^"'`\n]{4,})\2""")
# Unquoted assignments in env, ini and YAML files: SECRET_KEY=abc, api_key: abc.
SECRET_ASSIGN_BARE = re.compile(
    r"""(?im)^(\s*(?:export\s+)?[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|
    client[_-]?secret|credential|database_url|dsn)[\w.-]*\s*[:=]\s*)(?!["'`\[])(\S{4,})""".replace("\n    ", ""))
# Bank account numbers, known by the name they are stored under: bank_account = "62004518872", "accountNumber": 1234,
# iban: ZA... A bare 10- or 11-digit number could be anything (an order number, a timestamp), so the name decides.
BANK_ASSIGN = re.compile(
    r"""(?ix)(\b[\w.-]*(?:bank[_-]?acc(?:ount|t)?|acc(?:ount)?[_-]?(?:no|nr|num(?:ber)?)\b|acct|iban)[\w.-]*\b["']?\s*[:=]\s*)
    (["'`]?)([A-Z]{2}\d{2}[A-Z0-9 ]{8,30}[A-Z0-9]|\d[\d -]{4,32}\d)\2(?![\w.])""")
# Files that are never sent, whatever redaction would do.
NEVER_SEND = re.compile(r"(?i)(^|/)(\.env(\..*)?|.*\.(pem|key|p12|pfx|jks|keystore)|id_(rsa|dsa|ecdsa|ed25519)|"
                        r"credentials(\..*)?|secrets?\.(json|ya?ml|toml)|\.npmrc|\.pypirc|\.netrc)$")


def never_send(path: str) -> bool:
    return bool(NEVER_SEND.search(path)) and not path.endswith((".example", ".sample", ".template"))


# Long random-looking strings (high entropy) that slipped past the named patterns.
LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9/+_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9/+_-])")


def _looks_random(s: str) -> bool:
    if s.isdigit() or s.isalpha() and (s.islower() or s.isupper()):
        return False
    parts = [x for x in re.split(r"[-_./]", s) if x]
    if len(parts) >= 3 and all(x.isalpha() or x.isdigit() or len(x) <= 6 for x in parts):
        return False  # a hyphenated name (2026-08-20-browser-token-authentication, linux-arm64), not a token
    classes = sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    return classes >= 2 and len(set(s)) > 12


# A plain web address (no user:password@, no ?query that could carry a key) is public, even when the variable is
# called TOKEN_URL or AUTH_ENDPOINT. Hiding it makes reports harder to read and protects nothing.
PLAIN_URL = re.compile(r"^https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9._~/-]*)?$")


# Go module pseudo-versions (v0.0.0-20200622213623-75b288015ac9): a date and a commit, not personal data. Without
# this the date and its neighbours look like a card number and the library's name in a report is mangled.
GO_PSEUDO_VERSION = re.compile(r"\bv?\d+\.\d+\.\d+-(?:[0-9A-Za-z]+\.)*\d{14}-[0-9a-f]{12}\b")
_HELD = "\x00GOVERSION\x00"


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def redact(text: str) -> tuple[str, dict[str, int]]:
    """Return the redacted text and a count of what was removed, for the report."""
    counts: dict[str, int] = {}
    held = GO_PSEUDO_VERSION.findall(text)
    text = GO_PSEUDO_VERSION.sub(_HELD, text)

    def sub(label: str, pattern: re.Pattern, s: str, group: int = 0) -> str:
        def repl(m: re.Match) -> str:
            # A card number always passes the Luhn checksum (as the hygiene check requires); other long numbers
            # (order numbers, timestamps) are not cards.
            if label == "CARD" and not _luhn(re.sub(r"\D", "", m.group())):
                return m.group()
            counts[label] = counts.get(label, 0) + 1
            if group:
                return m.group(1) + m.group(2) + f"[REDACTED:{label}]" + m.group(2)
            return f"[REDACTED:{label}]"
        return pattern.sub(repl, s)

    def bank_repl(m: re.Match) -> str:
        counts["BANK_ACCOUNT"] = counts.get("BANK_ACCOUNT", 0) + 1
        return m.group(1) + m.group(2) + "[REDACTED:BANK_ACCOUNT]" + m.group(2)
    text = BANK_ASSIGN.sub(bank_repl, text)

    for label, pattern in PATTERNS:
        if label in ("IP",):
            continue
        text = sub(label, pattern, text)
    def named_repl(m: re.Match) -> str:
        if PLAIN_URL.match(m.group(3)):
            return m.group()
        counts["SECRET"] = counts.get("SECRET", 0) + 1
        return m.group(1) + m.group(2) + "[REDACTED:SECRET]" + m.group(2)
    text = SECRET_ASSIGN.sub(named_repl, text)

    def bare_repl(m: re.Match) -> str:
        if m.group(2).startswith("[REDACTED") or PLAIN_URL.match(m.group(2)):
            return m.group()
        counts["SECRET"] = counts.get("SECRET", 0) + 1
        return m.group(1) + "[REDACTED:SECRET]"
    text = SECRET_ASSIGN_BARE.sub(bare_repl, text)

    def long_repl(m: re.Match) -> str:
        if "[REDACTED" in m.group() or not _looks_random(m.group()):
            return m.group()
        counts["TOKEN"] = counts.get("TOKEN", 0) + 1
        return "[REDACTED:TOKEN]"
    text = LONG_TOKEN.sub(long_repl, text)

    def ip_repl(m: re.Match) -> str:
        parts = [int(p) for p in m.group().split(".")]
        if any(p > 255 for p in parts) or parts in ([127, 0, 0, 1], [0, 0, 0, 0]):
            return m.group()
        counts["IP"] = counts.get("IP", 0) + 1
        return "[REDACTED:IP]"
    text = PATTERNS[-1][1].sub(ip_repl, text)
    for v in held:
        text = text.replace(_HELD, v, 1)
    return text, counts
