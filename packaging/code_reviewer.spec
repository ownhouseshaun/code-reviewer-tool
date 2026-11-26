# PyInstaller recipe for the installed app. Builds one folder holding:
#   Code Reviewer (windowed app)  and  code-reviewer (console command, also runs the bundled scanners)
# Build:  pyinstaller packaging/code_reviewer.spec --noconfirm
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).parent
datas, binaries, hidden = [], [], []
for pkg in ("semgrep", "bandit", "pip_audit", "detect_secrets", "code_reviewer", "uvicorn", "webview",
            "keyring", "platformdirs", "anthropic", "tzdata"):
    d, b, h = collect_all(pkg)
    datas += d; binaries += b; hidden += h
# Public law texts (POPIA, EU AI Act) and the policies README. ISO texts are not bundled (copyright).
datas += [(str(ROOT / "policies" / "README.md"), "policies")]
for sub in ("laws", "frameworks", "tforge"):
    for f in (ROOT / "policies" / sub).glob("*"):
        if f.is_file():
            datas.append((str(f), f"policies/{sub}"))
# Native window components: WebView2 via pythonnet on Windows, WebKit via PyObjC on macOS.
extra = {"win32": ("clr_loader", "pythonnet"), "darwin": ("objc", "WebKit", "Foundation", "AppKit")}
for pkg in extra.get(sys.platform, ()):
    try:
        d, b, h = collect_all(pkg)
        datas += d; binaries += b; hidden += h
    except Exception:
        pass
hidden += ["argon2", "itsdangerous", "multipart", "jinja2", "yaml"]
# Libraries compiled with mypyc (e.g. tomli) ship a helper module with a build-specific name; find them all.
from importlib.metadata import distributions
for dist in distributions():
    for f in dist.files or []:
        name = Path(str(f)).name
        if "__mypyc" in name and "/" not in str(f).replace("\\", "/"):
            hidden.append(name.split(".")[0])


common = dict(pathex=[str(ROOT / "src")], binaries=binaries, datas=datas, hiddenimports=hidden,
              excludes=["tkinter", "PySide6", "PyQt5", "PyQt6"])
a_cli = Analysis([str(ROOT / "packaging" / "entry_cli.py")], **common)
a_app = Analysis([str(ROOT / "packaging" / "entry_app.py")], **common)
MERGE((a_cli, "entry_cli", "code-reviewer"), (a_app, "entry_app", "CodeReviewer"))

exe_cli = EXE(PYZ(a_cli.pure), a_cli.scripts, [], exclude_binaries=True, name="code-reviewer", console=True)
exe_app = EXE(PYZ(a_app.pure), a_app.scripts, [], exclude_binaries=True, name="CodeReviewer", console=False,
              icon=None)
coll = COLLECT(exe_cli, a_cli.binaries, a_cli.datas, exe_app, a_app.binaries, a_app.datas,
               name="CodeReviewer")
if sys.platform == "darwin":
    app = BUNDLE(coll, name="Code Reviewer.app", bundle_identifier="za.co.tforge.codereviewer",
                 info_plist={"NSHighResolutionCapable": True})
