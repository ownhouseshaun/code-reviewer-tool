# The project profile (`.code-reviewer.yml`)

The default checks run on every project. The profile adds what is specific to one project. It lives in the
project's repository, so it travels with the code and changes to it are reviewed.

The first time `code-reviewer` runs in a project without a profile (in a terminal), it asks the questions
below and writes the file. Without a profile, for example in an automated run, the default checks still run,
the AI review stays off, and "No project profile" is reported as a MED finding.

| Field | Values | What it changes |
|---|---|---|
| `project.owner` | a name | The person who signs off exceptions and known issues. Missing owner is a finding. |
| `stage` | `new` / `existing` | `new`: the review fails from MED up, and no known-issues draft is produced. `existing`: fails from HIGH up, and open problems are listed in `known-issues-draft.json` so they can be tracked with owners and due dates. BLOCKERs can never be parked in either stage. |
| `exposure` | `internal` / `public` | Recorded in the summary; unknown values are treated as `public`. |
| `users` | staff, customers, public, children | `children` adds POPIA s34 to the applicable regulations. |
| `data.*` | true / false | `special_personal_information` adds POPIA s26; `card_payments` adds PCI DSS. |
| `regions` | e.g. `[ZA, EU]` | `EU` adds GDPR. |
| `ai.approved_providers` | e.g. `[Anthropic]` | Any other AI provider found in the code is a HIGH finding. |
| `ai.approved_models` | e.g. `[claude-opus-5-5]` | Any other model name in the code is a HIGH finding. |
| `ai.ai_review` | true / false | Allows redacted code to be sent to Claude for the AI review. Off without a profile. |
| `approved_services` | names from "Where data goes" | Any other database, hosting, messaging, payment or telemetry service found is a HIGH finding. |
| `sensitive_routes` | e.g. `[/billing, /export]` | Each must have a login check (JavaScript/TypeScript routes), or it is a BLOCKER. |
| `notes` | text | Shown to reviewers. |

Leave a list out to switch its check off; an empty list (`[]`) means "nothing is approved".
Test files and `tests/fixtures/` are not counted as places data is sent or models are used.
