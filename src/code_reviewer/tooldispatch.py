"""`code-reviewer --tool NAME ARGS`: run a bundled scanner from inside the packaged apps.

The installers contain one Python runtime. Scanners that are Python packages (Semgrep, Bandit, pip-audit,
detect-secrets) are started through this, so they run exactly as they would from their own commands.
"""

from __future__ import annotations

import sys

ENTRY_POINTS = {
    # The `semgrep` launcher re-executes a separate `pysemgrep` program, which does not exist inside a packaged
    # app, so the Python engine is called directly. It still uses the bundled semgrep-core for matching.
    "semgrep": ("semgrep.console_scripts.pysemgrep", "main"),
    "bandit": ("bandit.cli.main", "main"),
    "pip-audit": ("pip_audit._cli", "audit"),
    "detect-secrets": ("detect_secrets.main", "main"),
}


def run_tool(name: str, args: list[str]) -> int:
    if name not in ENTRY_POINTS:
        print(f"unknown tool: {name}", file=sys.stderr)
        return 2
    module, func = ENTRY_POINTS[name]
    sys.argv = [name, *args]
    mod = __import__(module, fromlist=[func])
    try:
        result = getattr(mod, func)()
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    return result if isinstance(result, int) else 0
