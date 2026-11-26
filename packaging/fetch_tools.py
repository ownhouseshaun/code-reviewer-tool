"""Download the latest official gitleaks and Trivy releases for this OS into <dist>/tools (used by CI).

    python packaging/fetch_tools.py path/to/dist/CodeReviewer
Uses the GitHub CLI (gh), which is available and authenticated on GitHub's build machines.
"""
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

system, machine = platform.system(), platform.machine().lower()
arm = machine in ("arm64", "aarch64")
PATTERNS = {
    ("Windows", False): {"gitleaks": "*windows_x64.zip", "trivy": "*windows-64bit.zip"},
    ("Darwin", True): {"gitleaks": "*darwin_arm64.tar.gz", "trivy": "*macOS-ARM64.tar.gz"},
    ("Darwin", False): {"gitleaks": "*darwin_x64.tar.gz", "trivy": "*macOS-64bit.tar.gz"},
    ("Linux", False): {"gitleaks": "*linux_x64.tar.gz", "trivy": "*Linux-64bit.tar.gz"},
    ("Linux", True): {"gitleaks": "*linux_arm64.tar.gz", "trivy": "*Linux-ARM64.tar.gz"},
}[(system, arm)]
REPOS = {"gitleaks": "gitleaks/gitleaks", "trivy": "aquasecurity/trivy"}
dest = Path(sys.argv[1]) / "tools"
dest.mkdir(parents=True, exist_ok=True)
exe = ".exe" if system == "Windows" else ""
for tool, pattern in PATTERNS.items():
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["gh", "release", "download", "--repo", REPOS[tool], "--pattern", pattern, "--dir", d],
                       check=True)
        archive = next(Path(d).iterdir())
        print(f"{tool}: {archive.name}")
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive) as z:
                member = next(m for m in z.namelist() if Path(m).name == f"{tool}{exe}")
                with z.open(member) as src, open(dest / f"{tool}{exe}", "wb") as out:
                    shutil.copyfileobj(src, out)
        else:
            with tarfile.open(archive) as t:
                member = next(m for m in t.getmembers() if Path(m.name).name == tool)
                with t.extractfile(member) as src, open(dest / tool, "wb") as out:
                    shutil.copyfileobj(src, out)
        (dest / f"{tool}{exe}").chmod(0o755)
