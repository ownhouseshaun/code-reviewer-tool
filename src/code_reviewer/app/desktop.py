"""The installed app: runs the app on this PC only and shows it in its own window.

It listens on 127.0.0.1 (unreachable from the network) on a free port, with a random launch token that only
this window knows. If the window component is not available it opens the default browser instead.
"""

from __future__ import annotations

import os
import secrets
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def data_dir() -> Path:
    from platformdirs import user_data_dir
    return Path(os.environ.get("CODE_REVIEWER_DATA") or user_data_dir("code-reviewer", "TForge"))


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--review":  # the installed app can also run a review from its own command line
        from ..cli import main as cli_main
        return cli_main(argv[1:])

    import uvicorn
    from .server import create_app

    port, token = _free_port(), secrets.token_urlsafe(32)
    app = create_app("desktop", data_dir(), launch_token=token)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    url = f"http://127.0.0.1:{port}/launch?t={token}"

    try:
        import webview  # pywebview: Edge WebView2 on Windows, WebKit on macOS, GTK/Qt on Linux
        webview.create_window("Code Reviewer", url, width=1200, height=860, min_size=(900, 600))
        webview.start()
    except Exception as exc:
        print(f"Opening Code Reviewer in your browser ({type(exc).__name__}: no app window available).")
        webbrowser.open(url)
        try:
            while thread.is_alive():
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    server.should_exit = True
    return 0


if __name__ == "__main__":
    sys.exit(main())
