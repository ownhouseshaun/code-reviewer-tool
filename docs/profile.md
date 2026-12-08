# The project profile (`.code-reviewer.yml`)

The default checks run on every project. The profile adds what is specific to one project. It lives in the
project's repository, so it travels with the code and changes to it are reviewed.

The first time `code-reviewer` runs in a project without a profile (in a terminal), it asks the questions
below and writes the file. Without a profile, for example in an automated run, the default checks still run,
the AI review stays off, and "No project profile" is reported as a MED finding.

| Field | Values | What it changes |
|---|---|---|
| `project.owner` | a name | The person who signs off exceptions and known issues. Missing owner is a finding. |
| `project.description` | text | Shown in both reports and given to the AI review as context (redacted first). |
| `stage` | `new` / `existing` | `new`: the review always fails from MED up, and no known-issues draft is produced. `existing`: fails from MED up unless the owner chooses `review.strictness: standard` (then from HIGH up), and open problems are listed in `known-issues-draft.json` so they can be tracked with owners and due dates. BLOCKERs can never be parked in either stage. In the apps the stage is set when the project is added ("is this a new or an existing project?") and can't be changed afterwards. |
| `exposure` | `internal` / `public` | `public` (or `users` including customers or public) makes the project internet-facing: injection, login, access, transport, configuration and cryptography findings go from MED to HIGH, and missing security headers or rate limiting become HIGH findings on web projects. Unknown values are treated as `public`. |
| `users` | staff, customers, public, children | customers or public: internet-facing (above). children: POPIA s34 and privacy findings raised (below). |
| `data.*` | true / false | `special_personal_information`, `children` or `financial`: privacy, data-sharing and AI-provider findings go from MED to HIGH. `card_payments`: a valid card number anywhere in the code is a BLOCKER (otherwise HIGH) and PCI DSS Req 3 is added. |
| `regions` | e.g. `[ZA, EU]` | `EU`: GDPR Art 32 is added to privacy and secrets findings, GDPR Art 44 to data-transfer and AI-provider findings. |
| `ai.uses_ai` | true / false | `false` while the code talks to an AI provider: HIGH finding (undeclared AI use). |
| `ai.approved_providers` | e.g. `[Anthropic]` | Any other AI provider found in the code is a HIGH finding. Empty: not checked yet. |
| `ai.approved_models` | e.g. `[claude-opus-5-5]` | Any other model name in the code is a HIGH finding. Empty: not checked yet. |
| `ai.ai_review` | true / false | Allows redacted code to be sent to Claude for the AI review. Off without a profile. |
| `approved_services` | names from "Where data goes" | Any other database, hosting, messaging, payment or telemetry service found is a HIGH finding. Empty: not checked yet. |
| `sensitive_routes` | e.g. `[/billing, /export]` | Each must have a login check, or it is a BLOCKER. |
| `staff_only_routes` | e.g. `[/claims/import]` | Routes only staff or admins may use. Each must check the role, or it is a BLOCKER. Route names alone cannot show this (an "import" can be a customer's own upload), so the owner says which routes need it. |
| `notes` | text | Shown in both reports and given to the AI review as context. |
| `review.strictness` | `standard` / `strict` | `strict` fails the review from MED up (new projects always do). |
| `review.test_code` | `relaxed` / `strict` | `relaxed`: issues only in test code are noted at LOW. `strict`: full severity. Secrets in tests are always full severity. |
| `review.skip_paths` | e.g. `[legacy, docs/generated]` | Folders left out of the review; listed in the report so nothing is hidden. |

Every change the profile makes is listed in both reports under "How this project's profile shaped the review".
An empty or missing approved list means "not decided yet": that check is off and the profile notes it, instead
of flagging everything.
Test files and `tests/fixtures/` are not counted as places data is sent or models are used.

## New projects: filled in from the project brief

In the installed app and the web app, a project added as **new** starts with a project brief (see
[apps.md](apps.md#adding-a-project-new-or-existing)). Saving the brief writes these profile fields; on a new
project they come only from the brief, and an edit to them in the profile file is put back from the brief (the page
says which):

| Profile field | From the brief |
|---|---|
| `project.owner`, `project.description` | Business owner; the one-sentence summary |
| `stage`, `review.strictness` | Always `new` and `strict` |
| `exposure`, `users` | Who uses it (internal, external, both) and the user groups; external use, customers, partners, the public or children make it `public` |
| `data.*` | The kinds of information about people it will hold |
| `regions` | Where its users are |
| `ai.uses_ai`, `ai.approved_providers`, `ai.approved_models` | The AI section; "no AI" clears the lists, so any AI provider in the code is a finding |
| `approved_services` | The company in each "purpose: company" line of outside services |

A question not answered yet leaves the field as it is. The defaults are the stricter ones (personal information
yes, AI yes, strict), so an unfinished brief never makes the review more lenient.

