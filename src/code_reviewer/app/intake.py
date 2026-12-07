"""Getting a project's code into the app safely: a zip upload, a folder (installed app only) or a repository URL.

Uploaded code is untrusted. These rules apply to every source:
- It is only read, never run. No install scripts, no builds, no tests.
- Zips are checked before extraction: no absolute paths, no "..", a file-count and size cap, and a
  compression-ratio cap against zip bombs. Links (symlinks) are never created or followed: they are skipped
  and listed in the report, so the rest of the project is still reviewed.
- Repository URLs must be https and on an allowed host, so the web app cannot be used to reach internal systems.
- Private repositories use a read-only access token kept outside the app's pages (OS key store or server
  environment). It is passed to git in its environment, never on the command line or in the link, and is
  removed from any error message.
- The extracted copy lives in a temporary folder that is deleted when the review ends.
"""

from __future__ import annotations

import os
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

MAX_FILES = int(os.environ.get("CODE_REVIEWER_MAX_FILES", "60000"))
MAX_TOTAL_BYTES = int(os.environ.get("CODE_REVIEWER_MAX_BYTES", str(1024 * 1024 * 1024)))  # 1 GiB unpacked
MAX_RATIO = 200  # unpacked size / packed size for any single entry
ALLOWED_GIT_HOSTS = {h.strip().lower() for h in
                     os.environ.get("CODE_REVIEWER_GIT_HOSTS", "github.com,bitbucket.org").split(",") if h.strip()}


class IntakeError(ValueError):
    """The code could not be accepted; the message is safe to show to the user."""


def extract_zip(zip_path: Path, dest: Path, skipped: list[str] | None = None) -> Path:
    """Extract a zip safely and return the project root (the single top folder if there is one).
    Links are skipped and their names appended to `skipped`."""
    skipped = skipped if skipped is not None else []
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile:
        raise IntakeError("That file is not a valid zip archive.")
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise IntakeError(f"The zip has {len(infos):,} entries; the limit is {MAX_FILES:,}.")
        total = 0
        for info in infos:
            # Windows' Compress-Archive writes folders with backslashes ("tests\\fixtures\\app.py"). Without this,
            # each such entry becomes one oddly named file and folder-based rules (skip lists, tests) stop matching.
            info.filename = info.filename.replace("\\", "/")
            name = info.filename
            parts = PurePosixPath(name).parts
            if name.startswith(("/", "\\")) or (parts and ":" in parts[0]) or ".." in parts:
                raise IntakeError(f"The zip contains an unsafe path ({name!r}) and was rejected.")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                skipped.append(name)
                continue
            total += info.file_size
            if total > MAX_TOTAL_BYTES:
                raise IntakeError("The zip is too large once unpacked.")
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO and info.file_size > 10_000_000:
                raise IntakeError(f"{name!r} compresses suspiciously well (possible zip bomb) and was rejected.")
        dest.mkdir(parents=True, exist_ok=True)
        root = dest.resolve()
        for info in infos:
            if stat.S_ISLNK(info.external_attr >> 16):
                continue  # never create or follow links
            target = (dest / info.filename).resolve()
            if root not in target.parents and target != root:
                raise IntakeError(f"The zip contains an unsafe path ({info.filename!r}).")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                remaining = info.file_size + 1
                while chunk := src.read(1024 * 1024):
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise IntakeError(f"{info.filename!r} is larger than its header says; rejected.")
                    out.write(chunk)
            os.chmod(target, 0o600)  # never executable
    entries = [p for p in dest.iterdir() if p.name != "__MACOSX"]
    return entries[0] if len(entries) == 1 and entries[0].is_dir() else dest


def zip_fingerprint(zip_path: Path) -> str:
    """The start of the zip's SHA-256, shown with its name in every report so anyone can confirm which file was
    reviewed (PowerShell: Get-FileHash file.zip; Linux/macOS: sha256sum file.zip)."""
    import hashlib
    h = hashlib.sha256()
    with open(zip_path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()[:16].upper()


def check_git_url(url: str) -> str:
    u = urlparse(url.strip())
    if u.scheme != "https":
        raise IntakeError("Only https repository links are accepted.")
    if (u.hostname or "").lower() not in ALLOWED_GIT_HOSTS:
        raise IntakeError(f"Repository host not allowed. Allowed: {', '.join(sorted(ALLOWED_GIT_HOSTS))}.")
    if u.username or u.password:
        raise IntakeError("Don't put credentials in the link. For private repositories, upload a zip instead.")
    return url.strip()


TOKEN_USER = {"github.com": "x-access-token", "bitbucket.org": "x-token-auth"}


def _auth_env(url: str, token: str | None) -> dict[str, str]:
    """git reads this header from its environment, so the token never appears in the process list or the URL."""
    if not token:
        return {}
    import base64
    host = (urlparse(url).hostname or "").lower()
    user = TOKEN_USER.get(host, "x-access-token")
    basic = base64.b64encode(f"{user}:{token}".encode()).decode()   # the HTTP Basic login format git expects
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.https://{host}/.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"}


def clone_repo(url: str, ref: str | None, dest: Path, token: str | None = None) -> Path:
    url = check_git_url(url)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "echo", **_auth_env(url, token)}
    cmd = ["git", "-c", "protocol.file.allow=never", "-c", "core.hooksPath=/dev/null", "clone", "--quiet",
           "--no-recurse-submodules", url, str(dest)]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=600, env=env)
        if ref:
            subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", ref], check=True,
                           capture_output=True, text=True, timeout=120, env=env)
    except FileNotFoundError:
        raise IntakeError("git is not installed on this machine. Download the repository as a zip instead.")
    except subprocess.CalledProcessError as exc:
        last = (exc.stderr or "").strip().splitlines()[-1][:160] if exc.stderr else "git failed"
        if token:
            last = last.replace(token, "[token]")
        private = any(w in last.lower() for w in ("authentication", "not found", "could not read username", "403", "401"))
        if private and not token:
            hint = ("It looks private. Ask an administrator to add a read-only access token for "
                    f"{urlparse(url).hostname} (see Settings), or download the repository as a zip.")
        elif private:
            hint = ("The access token was refused or cannot see this repository. Check that it has read access to it "
                    "and has not expired, or download the repository as a zip.")
        else:
            hint = "Check the link and branch, or download the repository as a zip."
        raise IntakeError(f"The repository could not be fetched. {hint} (git said: {last})")
    except subprocess.TimeoutExpired:
        raise IntakeError("Fetching the repository took too long.")
    return dest


def check_folder(path: str) -> Path:
    p = Path(path).expanduser().resolve()
    if not p.is_dir():
        raise IntakeError("That folder does not exist.")
    return p
