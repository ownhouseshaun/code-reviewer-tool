"""Who may use the app, and where its secrets live.

Installed app: one user, reachable only from this PC. It listens on 127.0.0.1 only, and a random launch token
(set as a cookie when the window opens) is required on every request, so other programs and web pages on the
same PC cannot drive it. The Host header must be the loopback address (blocks DNS-rebinding tricks).

Web app: named users with argon2-hashed passwords, a signed HttpOnly SameSite=Strict session cookie (Secure when
served over HTTPS), a CSRF token on every form, login attempt limits, one login error message for every failure,
and an append-only audit log of logins, settings changes and reviews.

AI gateway key: installed app keeps it in the operating system's key store (Windows Credential Manager, macOS
Keychain, Linux Secret Service). Web app reads it from the environment of the server process. Never in a file.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from itsdangerous import BadSignature, URLSafeTimedSerializer
from .. import timefmt

KEYRING_SERVICE = "tforge-code-reviewer"
SESSION_SECONDS = 8 * 3600
_ph = PasswordHasher()


# --- users (web app) ---------------------------------------------------------------------------------------
class Users:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()

    def _load(self) -> dict:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def add(self, username: str, password: str, admin: bool = False) -> None:
        if len(password) < 12:
            raise ValueError("Passwords must be at least 12 characters.")
        with self._lock:
            users = self._load()
            users[username.lower()] = {"hash": _ph.hash(password), "admin": admin}
            self.path.write_text(json.dumps(users, indent=1))
            os.chmod(self.path, 0o600)

    def verify(self, username: str, password: str) -> dict | None:
        user = self._load().get(username.lower())
        try:
            if user and _ph.verify(user["hash"], password):
                return {"name": username.lower(), "admin": bool(user.get("admin"))}
        except (VerificationError, InvalidHashError):
            pass
        if not user:
            _ph.hash(password)  # same work either way, so timing doesn't reveal which accounts exist
        return None

    def any(self) -> bool:
        return bool(self._load())


class LoginLimiter:
    """At most 5 failures per account and 20 per address in 15 minutes."""

    def __init__(self):
        self.fail: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str) -> list[float]:
        now = time.time()
        self.fail[key] = [t for t in self.fail.get(key, []) if now - t < 900]
        return self.fail[key]

    def blocked(self, user: str, ip: str) -> bool:
        with self._lock:
            return len(self._recent("u:" + user.lower())) >= 5 or len(self._recent("ip:" + ip)) >= 20

    def failed(self, user: str, ip: str) -> None:
        with self._lock:
            self._recent("u:" + user.lower()).append(time.time())
            self._recent("ip:" + ip).append(time.time())


class Sessions:
    def __init__(self, secret: str):
        self.s = URLSafeTimedSerializer(secret, salt="cr-session")

    def issue(self, user: dict) -> str:
        return self.s.dumps({"u": user["name"], "a": user["admin"], "c": secrets.token_urlsafe(16)})

    def read(self, token: str | None) -> dict | None:
        if not token:
            return None
        try:
            return self.s.loads(token, max_age=SESSION_SECONDS)
        except BadSignature:
            return None


def csrf_ok(session: dict | None, submitted: str | None) -> bool:
    return bool(session and submitted and hmac.compare_digest(session["c"], submitted))


def load_or_create_secret(path: Path) -> str:
    if path.exists():
        return path.read_text().strip()
    value = secrets.token_urlsafe(48)
    path.write_text(value)
    os.chmod(path, 0o600)
    return value


class Audit:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()

    def log(self, who: str, action: str, detail: str = "", ip: str = "") -> None:
        line = json.dumps({"time": timefmt.now().isoformat(timespec="seconds"), "user": who,
                           "action": action, "detail": detail, "ip": ip})
        with self._lock, open(self.path, "a") as f:
            f.write(line + "\n")


# --- private repository tokens ----------------------------------------------------------------------------
GIT_HOST_KEYS = {"github.com": "GITHUB", "bitbucket.org": "BITBUCKET"}
# Values copied from instructions instead of a real token. Treated as "no token", and the pages say so.
PLACEHOLDER_TOKEN = re.compile(r"(?i)^(your[_-]?token|<.*>|token|changeme|xxx+|none|null|\$\{?\w+\}?)$")


class GitTokens:
    """Read-only access tokens for private repositories, one per host.

    Installed app: kept in the OS key store, set on the Settings page.
    Web app, in order of use: a token typed for one review (kept in memory for an hour, see held.py), a token an
    administrator saved on the Settings page, then CODE_REVIEWER_GITHUB_TOKEN / CODE_REVIEWER_BITBUCKET_TOKEN in
    the server environment. Saved tokens are encrypted with a key that is NOT in the data folder
    (CODE_REVIEWER_SECRET_KEY, or the file named by CODE_REVIEWER_SECRET_KEY_FILE, by default the Docker secret
    /run/secrets/code_reviewer_key). Without that key, saving is switched off, so a copy of the data folder alone
    never reveals a token."""

    MIN_KEY = 32

    def __init__(self, mode: str, data_dir: Path | None = None):
        self.mode = mode
        self.path = Path(data_dir) / "git-tokens.enc" if data_dir else None

    # --- the key for saved tokens (web app) ---------------------------------------------------------------
    def _fernet(self):
        raw = os.environ.get("CODE_REVIEWER_SECRET_KEY", "")
        if not raw:
            f = Path(os.environ.get("CODE_REVIEWER_SECRET_KEY_FILE", "/run/secrets/code_reviewer_key"))
            try:
                raw = f.read_text().strip()
            except OSError:
                raw = ""
        if len(raw) < self.MIN_KEY or PLACEHOLDER_TOKEN.match(raw):
            return None
        import base64
        import hashlib
        from cryptography.fernet import Fernet
        return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"code-reviewer git tokens|" + raw.encode()).digest()))

    def can_save(self) -> bool:
        return self.mode == "desktop" or (self.path is not None and self._fernet() is not None)

    def _saved(self) -> dict[str, str]:
        f = self._fernet()
        if not (self.path and f and self.path.exists()):
            return {}
        try:
            return json.loads(f.decrypt(self.path.read_bytes()))
        except Exception:   # wrong key (it was changed) or a damaged file: treat as nothing saved
            return {}

    # --- reading ------------------------------------------------------------------------------------------
    def get(self, host: str) -> str | None:
        raw = self._raw(host)
        return None if not raw or PLACEHOLDER_TOKEN.match(raw.strip()) else raw.strip()

    def _raw(self, host: str) -> str | None:
        key = GIT_HOST_KEYS.get((host or "").lower())
        if not key:
            return None
        if self.mode == "web":
            return self._saved().get(key) or os.environ.get(f"CODE_REVIEWER_{key}_TOKEN") or None
        try:
            import keyring
            return keyring.get_password(KEYRING_SERVICE, f"git-{key.lower()}")
        except Exception:
            return None

    def source(self, host: str) -> str:
        key = GIT_HOST_KEYS.get((host or "").lower(), "")
        if self.mode == "web" and self._saved().get(key):
            return "saved"
        return "set" if self.get(host) else "none"

    # --- saving -------------------------------------------------------------------------------------------
    def save(self, host: str, token: str) -> None:
        key = GIT_HOST_KEYS.get(host)
        token = token.strip()
        if not key or not token:
            return
        if PLACEHOLDER_TOKEN.match(token):
            raise ValueError("That looks like an example value, not a real token.")
        if self.mode == "desktop":
            import keyring
            keyring.set_password(KEYRING_SERVICE, f"git-{key.lower()}", token)
            return
        f = self._fernet()
        if f is None:
            raise ValueError("Saving tokens is switched off: the server has no secret key (CODE_REVIEWER_SECRET_KEY).")
        saved = self._saved()
        saved[key] = token
        tmp = self.path.with_suffix(".tmp")
        tmp.write_bytes(f.encrypt(json.dumps(saved).encode()))
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)

    def remove(self, host: str) -> None:
        key = GIT_HOST_KEYS.get(host)
        if self.mode == "desktop":
            try:
                import keyring
                keyring.delete_password(KEYRING_SERVICE, f"git-{key.lower()}")
            except Exception:
                pass
            return
        f, saved = self._fernet(), self._saved()
        if f and key in saved:
            saved.pop(key)
            self.path.write_bytes(f.encrypt(json.dumps(saved).encode()))

    def status(self) -> dict[str, str]:
        """'saved', 'set', 'none', or 'placeholder' (an example value such as YOUR_TOKEN was set instead)."""
        out = {}
        for host in GIT_HOST_KEYS:
            raw = self._raw(host)
            st = self.source(host)
            out[host] = st if st != "none" else ("placeholder" if raw and raw.strip() else "none")
        return out


# --- AI settings ------------------------------------------------------------------------------------------
class AISettings:
    """Gateway address and model in a settings file; the key in the OS key store (installed) or env (web)."""

    def __init__(self, path: Path, mode: str):
        self.path, self.mode = path, mode

    def get(self) -> dict:
        data = json.loads(self.path.read_text()) if self.path.exists() else {}
        return {"base_url": data.get("base_url", ""), "model": data.get("model", "claude-opus-5-5"),
                "has_key": bool(self.key())}

    def save(self, base_url: str, model: str, key: str | None) -> None:
        self.path.write_text(json.dumps({"base_url": base_url.strip(), "model": model.strip() or "claude-opus-5-5"}))
        if key and self.mode == "desktop":
            import keyring
            keyring.set_password(KEYRING_SERVICE, "ai-key", key)

    def key(self) -> str | None:
        if self.mode == "web":
            return os.environ.get("CODE_REVIEWER_AI_KEY") or None
        try:
            import keyring
            return keyring.get_password(KEYRING_SERVICE, "ai-key")
        except Exception:
            return None

    def for_engine(self) -> dict:
        s = self.get()
        out = {"model": s["model"]}
        if s["base_url"]:
            out["base_url"] = s["base_url"]
        key = self.key()
        if key:
            out["api_key"] = key
        return out
