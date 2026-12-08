"""Where the app keeps projects, their profiles and every review's reports.

Installed app: the user's data folder (e.g. %APPDATA%\\TForge\\code-reviewer on Windows, ~/Library/Application
Support/code-reviewer on macOS, ~/.local/share/code-reviewer on Linux). Web app: a folder set by the admin.
Only reports and profiles are kept. The reviewed code is kept encrypted for one hour so the review can be run
again (see held.py), then deleted.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
from pathlib import Path

from .. import timefmt

_LOCK = threading.RLock()


def _now() -> str:
    return timefmt.stamp()


def slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48]
    return s or "project"


class Store:
    def __init__(self, root: Path):
        self.root = Path(root)
        (self.root / "projects").mkdir(parents=True, exist_ok=True)
        (self.root / "runs").mkdir(parents=True, exist_ok=True)

    # --- projects -------------------------------------------------------------------------------------
    def _pdir(self, pid: str) -> Path:
        if not re.fullmatch(r"[a-z0-9-]{1,64}", pid):
            raise KeyError(pid)
        return self.root / "projects" / pid

    def projects(self) -> list[dict]:
        out = []
        for d in sorted((self.root / "projects").iterdir()):
            meta = d / "project.json"
            if meta.exists():
                out.append(json.loads(meta.read_text()))
        return sorted(out, key=lambda p: p.get("updated", ""), reverse=True)

    def project(self, pid: str) -> dict:
        meta = self._pdir(pid) / "project.json"
        if not meta.exists():
            raise KeyError(pid)
        return json.loads(meta.read_text())

    def create_project(self, name: str, profile_yaml: str, created_by: str = "", kind: str = "existing") -> str:
        """kind: "existing" (code already written: review it) or "new" (nothing built yet: the brief comes first)."""
        if kind not in ("new", "existing"):
            raise ValueError(kind)
        with _LOCK:
            base = slug(name)
            pid, n = base, 2
            while (self.root / "projects" / pid).exists():
                pid, n = f"{base}-{n}", n + 1
            d = self._pdir(pid)
            d.mkdir()
            (d / "profile.yml").write_text(profile_yaml)
            (d / "project.json").write_text(json.dumps(
                {"id": pid, "name": name, "kind": kind, "created": _now(), "updated": _now(),
                 "created_by": created_by}, indent=1))
            return pid

    def touch(self, pid: str) -> None:
        """Record that something changed in the project (a review ran, the profile was saved)."""
        with _LOCK:
            meta = self.project(pid)
            meta["updated"] = _now()
            (self._pdir(pid) / "project.json").write_text(json.dumps(meta, indent=1))

    def delete_project(self, pid: str) -> int:
        """Delete a project, its profile and every review of it. Returns how many reviews were removed."""
        import shutil
        with _LOCK:
            d = self._pdir(pid)
            if not (d / "project.json").exists():
                raise KeyError(pid)
            gone = 0
            for r in self.runs(pid, limit=100_000):
                if r.get("state") in ("queued", "running"):
                    raise RuntimeError("A review of this project is still running. Wait for it to finish.")
            for r in self.runs(pid, limit=100_000):
                shutil.rmtree(self._rdir(r["id"]), ignore_errors=True)
                gone += 1
            shutil.rmtree(d)
            return gone

    def delete_run(self, rid: str) -> str:
        """Delete one review and its reports. Returns the project id."""
        import shutil
        with _LOCK:
            r = self.run(rid)
            if r.get("state") in ("queued", "running"):
                raise RuntimeError("This review is still running. Wait for it to finish.")
            shutil.rmtree(self._rdir(rid))
            return r["project"]

    def profile_text(self, pid: str) -> str:
        return (self._pdir(pid) / "profile.yml").read_text()

    def save_profile(self, pid: str, text: str) -> None:
        with _LOCK:
            d = self._pdir(pid)
            (d / "profile.yml").write_text(text)
            meta = self.project(pid)
            meta["updated"] = _now()
            (d / "project.json").write_text(json.dumps(meta, indent=1))

    def brief(self, pid: str) -> dict:
        """A new project's brief (see brief.py); empty until it is first saved."""
        f = self._pdir(pid) / "brief.json"
        return json.loads(f.read_text()).get("answers", {}) if f.exists() else {}

    def brief_meta(self, pid: str) -> dict:
        f = self._pdir(pid) / "brief.json"
        if not f.exists():
            return {}
        data = json.loads(f.read_text())
        return {k: data.get(k, "") for k in ("updated", "updated_by")}

    def save_brief(self, pid: str, answers: dict, by: str = "") -> None:
        with _LOCK:
            d = self._pdir(pid)
            meta = self.project(pid)
            tmp = d / "brief.json.tmp"
            tmp.write_text(json.dumps({"answers": answers, "updated": _now(), "updated_by": by}, indent=1))
            tmp.replace(d / "brief.json")
            meta["updated"] = _now()
            (d / "project.json").write_text(json.dumps(meta, indent=1))

    # --- runs -----------------------------------------------------------------------------------------
    def _rdir(self, rid: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,40}", rid):
            raise KeyError(rid)
        return self.root / "runs" / rid

    def new_run(self, pid: str, source: str, started_by: str = "", code_name: str = "", held: str = "") -> str:
        with _LOCK:
            rid = timefmt.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
            d = self._rdir(rid)
            d.mkdir()
            self._write_run(rid, {"id": rid, "project": pid, "source": source, "started": _now(),
                                  "started_by": started_by, "state": "queued", "log": [], "outcome": None,
                                  "code_name": code_name, "held": held})
            return rid

    def _write_run(self, rid: str, data: dict) -> None:
        tmp = self._rdir(rid) / "run.json.tmp"
        tmp.write_text(json.dumps(data, indent=1))
        tmp.replace(self._rdir(rid) / "run.json")

    def run(self, rid: str) -> dict:
        f = self._rdir(rid) / "run.json"
        if not f.exists():
            raise KeyError(rid)
        return json.loads(f.read_text())

    def update_run(self, rid: str, **changes) -> None:
        with _LOCK:
            data = self.run(rid)
            log = changes.pop("log_line", None)
            if log:
                data["log"].append(log)
            data.update(changes)
            self._write_run(rid, data)

    def runs(self, pid: str | None = None, limit: int = 50) -> list[dict]:
        out = []
        for d in sorted((self.root / "runs").iterdir(), reverse=True):
            f = d / "run.json"
            if f.exists():
                r = json.loads(f.read_text())
                if pid is None or r["project"] == pid:
                    out.append(r)
            if len(out) >= limit:
                break
        return out

    def report_dir(self, rid: str) -> Path:
        return self._rdir(rid) / "reports"
