# Three ways to run Code Reviewer

All three call the same engine and give the same result.

| Version | For | Start it |
|---|---|---|
| Command | developers, deploy pipelines | `code-reviewer` in the project folder |
| Installed app | anyone, on their own PC | Install from the Windows `.exe`, macOS `.dmg` or Linux `.tar.gz`, then open "Code Reviewer" |
| Web app | the team, through a browser on the office network | `code-reviewer-web serve --host 0.0.0.0` on the server |

## Installers

Built by the `build-apps` GitHub workflow (Actions tab, "Run workflow", or push a `v*` tag). Each build is
smoke-tested: the packaged app reviews the planted-flaw fixture and must run every scanner and find the flaws.
Download the installers from the workflow run's artifacts.

- Windows 10/11, 64-bit. Unsigned for now, so Windows SmartScreen shows "More info, Run anyway" once.
- macOS on Apple Silicon (M1 or later). Semgrep has no Intel-Mac build. Unsigned, so right-click, Open the
  first time.
- Linux with glibc 2.34 or newer (e.g. Ubuntu 22.04+). Unpack and run `./install.sh`.
  The app window needs GTK WebKit; without it the app opens in the default browser instead.

Code signing (Windows certificate, Apple Developer ID) removes those warnings; it is a paid step for later.

## Web app

```bash
code-reviewer-web add-user shaun --admin
```

```bash
code-reviewer-web serve --host 0.0.0.0 --port 8600 --data /srv/code-reviewer
```

Put it behind HTTPS (e.g. nginx with the internal CA) and add `--https` so cookies are marked Secure.
The AI key is set as `CODE_REVIEWER_AI_KEY` in the server's environment, never in the app.
Docker: see the comments in the `Dockerfile`.
