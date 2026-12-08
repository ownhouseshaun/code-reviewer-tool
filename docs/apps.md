# Three ways to run Code Reviewer

All three call the same engine and give the same result.

| Version | For | Start it |
|---|---|---|
| Command | developers, deploy pipelines | `code-reviewer` in the project folder |
| Installed app | anyone, on their own PC | Install from the Windows `.exe`, macOS `.dmg` or Linux `.tar.gz`, then open "Code Reviewer" |
| Web app | testing on your own PC now; later the team, on a dedicated server | Docker Desktop on your PC (below) |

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

## Web app: test on your own PC first

Don't run it on a shared or production server (such as ATLAS) while it is being tested. With Docker Desktop, in PowerShell:

```powershell
git clone https://github.com/ownhouseshaun/code-reviewer-tool.git "$HOME\code-reviewer-tool"
cd "$HOME\code-reviewer-tool"; docker build -t code-reviewer .
docker volume create cr-data
docker run -it --rm -v cr-data:/data --entrypoint code-reviewer-web code-reviewer add-user shaun --admin --data /data
docker run -d --name code-reviewer-web -p 127.0.0.1:8600:8600 -v cr-data:/data --entrypoint code-reviewer-web code-reviewer serve --host 0.0.0.0 --data /data
```

Then open http://localhost:8600 (reachable from this PC only). Remove it with `docker rm -f code-reviewer-web`,
`docker volume rm cr-data` and `docker rmi code-reviewer`.

The build takes a few minutes. Everything it needs comes from official images on Docker Hub, the same place as the
Python base image: Trivy, gitleaks, Node.js, and git from Debian's own `buildpack-deps` image. Nothing is downloaded
from GitHub or from Debian's package servers. The other downloads (the Python packages and Trivy's vulnerability
database) have time limits, so a stalled connection stops the build with a message instead of leaving it hanging.

## Adding a project: new or existing

Every project is added with a name and one question: **is this a new or an existing project?**

- **Existing project** (the code is already written): the project page opens on "Review the code". Its profile is an
  existing project's: strict by default, and open problems can be recorded as known issues with owners and due dates.
- **New project** (nothing is built yet): the project page opens on the **project brief** instead of a code upload.
  The brief asks what the product is and for whom, the problem and measurable goals, users, roles and sign-in, the
  first release's features, the information it holds (POPIA), AI use (EU AI Act screening), outside services,
  hosting, quality targets, sector rules and who runs it after launch. Save as often as you like. From the answers,
  by fixed rules and without AI, the page shows:
  - **What is missing or needs attention**: unanswered questions that apply to this project, contradictions
    ("internal" but used by customers), answers too thin to plan from (goals without a number), and decisions the law
    or the risk calls for before design (special information, transfers abroad, prohibited or high-risk AI use).
  - **A product and development plan** to open or download (Markdown): the product, access-control matrix, scope,
    privacy duties, AI controls, security requirements, quality targets, a roadmap from agreeing the brief to running
    it, and the open questions.
  - **The project profile, filled in from the brief**: owner, description, who can reach it, users, the information
    it holds, regions, AI providers and models, outside services. On a new project these come only from the brief, so
    the two can never disagree; routes, folders to skip and notes are still set on the profile.
  - **Review the code**, for when the first code is written. A new project fails at MED from the first commit and
    can't park known issues.

The stage is set by this question and can't be changed on the profile afterwards. Projects added before 0.9.22 keep
the stage their profile already had.

## Web app: on a dedicated server (after testing)

```bash
code-reviewer-web add-user shaun --admin
```

```bash
code-reviewer-web serve --host 0.0.0.0 --port 8600 --data /srv/code-reviewer
```

Put it behind HTTPS (e.g. nginx with the internal CA) and add `--https` so cookies are marked Secure.
The AI key is set as `CODE_REVIEWER_AI_KEY` in the server's environment, never in the app.
Private repositories, three ways (used in this order):
1. Type a read-only token in "Review the code" for one review (the "?" button explains how to create one). It is
   kept in memory only, never on disk, for one hour so the review can be run again, then deleted. Only accepted on
   localhost or HTTPS.
2. An administrator saves one in Settings. Saved tokens are encrypted with a key kept outside the data folder:
   start the container with `-e CODE_REVIEWER_SECRET_KEY=<long random value>` (or a Docker secret named
   `code_reviewer_key`). Without that key, saving is switched off.
3. `CODE_REVIEWER_GITHUB_TOKEN` / `CODE_REVIEWER_BITBUCKET_TOKEN` in the server's environment.
The installed app keeps tokens in the OS key store, set on its Settings page.

Running a review again: the uploaded code is kept encrypted for one hour (key in memory only, so a restart makes it
unreadable and it is wiped), with "Run the review again" and "Delete it now" buttons. Then it is deleted automatically. Times are shown in South African time; set `CODE_REVIEWER_TZ` to change it.
Docker: see the comments in the `Dockerfile`.
