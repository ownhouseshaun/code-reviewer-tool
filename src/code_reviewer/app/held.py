"""Code and access tokens kept for one hour so a review can be run again without uploading again.

- An uploaded zip is kept encrypted (AES-256-GCM) with a key that exists only in this process's memory. If the app
  stops, the key is gone and anything left on disk can never be read; it is wiped at the next start.
- A token typed for one review is kept in memory only, never on disk, for the same hour.
- After HOLD_SECONDS both are deleted automatically, and the user can delete them sooner.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import struct
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import timefmt

HOLD_SECONDS = int(os.environ.get("CODE_REVIEWER_HOLD_SECONDS", "3600"))
CHUNK = 1024 * 1024
_ID = re.compile(r"[a-f0-9]{24}")


def code_name(label: str, zip_path: Path | None = None) -> str:
    """A comparable name for the code: the zip's single top folder (or its file name), or the repository name.
    "code-reviewer-tool-main (1).zip" and "code-reviewer-tool-main.zip" give the same name."""
    name = ""
    if zip_path is not None:
        try:
            with zipfile.ZipFile(zip_path) as zf:
                tops = {PurePosixPath(n.replace("\\", "/")).parts[0] for n in zf.namelist()
                        if n.strip("/") and not n.startswith("__MACOSX")}
            if len(tops) == 1:
                name = tops.pop()
        except (zipfile.BadZipFile, OSError, IndexError):
            pass
    if not name:
        name = re.split(r"[/\\]", label.rstrip("/"))[-1]
    name = re.sub(r"\.(zip|git)$", "", name.lower())
    name = re.sub(r"\s*\(\d+\)$", "", name)
    name = re.sub(r"[-_.](main|master|develop|dev|trunk)$", "", name)
    return re.sub(r"[^a-z0-9]+", "", name)


class Held:
    def __init__(self, root: Path):
        self.root = Path(root) / "held"
        shutil.rmtree(self.root, ignore_errors=True)   # the previous process's key is gone: unreadable, so wipe
        self.root.mkdir(parents=True, exist_ok=True)
        self._key = AESGCM.generate_key(bit_length=256)
        self._tokens: dict[str, str] = {}
        self._lock = threading.RLock()
        self.now = time.time          # replaceable in tests
        threading.Thread(target=self._sweeper, daemon=True, name="held-sweeper").start()

    # --- keeping ------------------------------------------------------------------------------------------
    def keep(self, pid: str, kind: str, label: str, value: str = "", ref: str | None = None,
             zip_path: Path | None = None, token: str | None = None) -> str:
        hid = secrets.token_hex(12)
        d = self.root / hid
        d.mkdir(mode=0o700)
        if zip_path is not None:
            self._encrypt(zip_path, d / "code.enc")
        expires = self.now() + HOLD_SECONDS
        meta = {"id": hid, "pid": pid, "kind": kind, "label": label, "value": value if kind != "zip" else "",
                "ref": ref, "code_name": code_name(label, zip_path), "expires": expires,
                "expires_local": timefmt.stamp(datetime.fromtimestamp(expires, timezone.utc)), "has_token": bool(token)}
        (d / "meta.json").write_text(json.dumps(meta))
        if token:
            with self._lock:
                self._tokens[hid] = token
        return hid

    def get(self, hid: str) -> dict | None:
        if not _ID.fullmatch(hid or ""):
            return None
        f = self.root / hid / "meta.json"
        try:
            meta = json.loads(f.read_text())
        except (OSError, ValueError):
            return None
        if meta["expires"] <= self.now():
            self.delete(hid)
            return None
        return meta

    def for_project(self, pid: str) -> list[dict]:
        out = []
        for d in self.root.iterdir():
            meta = self.get(d.name)
            if meta and meta["pid"] == pid:
                out.append(meta)
        return sorted(out, key=lambda m: m["expires"], reverse=True)

    def token(self, hid: str) -> str | None:
        if not self.get(hid):          # outside the lock: an expired entry is deleted, which takes the lock
            return None
        with self._lock:
            return self._tokens.get(hid)

    def open_zip(self, hid: str, dest: Path) -> Path:
        """Decrypt the kept zip to `dest` (the caller deletes it after the review)."""
        src = self.root / hid / "code.enc"
        aes = AESGCM(self._key)
        with open(src, "rb") as fin, open(dest, "wb") as fout:
            while header := fin.read(16):
                nonce, size = header[:12], struct.unpack(">I", header[12:])[0]
                fout.write(aes.decrypt(nonce, fin.read(size), hid.encode()))
        os.chmod(dest, 0o600)
        return dest

    def delete(self, hid: str) -> None:
        if not _ID.fullmatch(hid or ""):
            return
        with self._lock:
            self._tokens.pop(hid, None)
        shutil.rmtree(self.root / hid, ignore_errors=True)

    # --- internals ----------------------------------------------------------------------------------------
    def _encrypt(self, src: Path, dest: Path) -> None:
        aes = AESGCM(self._key)
        aad = dest.parent.name.encode()
        with open(src, "rb") as fin, open(dest, "wb") as fout:
            while chunk := fin.read(CHUNK):
                nonce = os.urandom(12)
                ct = aes.encrypt(nonce, chunk, aad)
                fout.write(nonce + struct.pack(">I", len(ct)) + ct)
        os.chmod(dest, 0o600)

    def sweep(self) -> None:
        for d in list(self.root.iterdir()):
            self.get(d.name)          # deletes it when expired
            # A folder without details is a keep() that failed part-way (a large upload is still being encrypted
            # for a few seconds); give it ten minutes before treating it as abandoned.
            try:
                if d.exists() and not (d / "meta.json").exists() and self.now() - d.stat().st_mtime > 600:
                    shutil.rmtree(d, ignore_errors=True)
            except OSError:
                pass

    def _sweeper(self) -> None:
        while True:
            time.sleep(60)
            try:
                self.sweep()
            except OSError:
                pass
