# Stage 2 detailed plan: AI joins the review, TForge IP protected

Starts only when Stage 1 is complete and signed off (principle 8). Until then the AI review stays locked in code.

**Goal:** an AI model reviews alongside the rules, mainly for what rules cannot judge (business logic, "can user A
see user B's records", whether a flagged pattern is really reachable), **without any TForge intellectual property
ever leaving in readable form**, and without the AI ever being able to weaken the result.

**Option to evaluate first (2.0):** a model that runs on TForge's own hardware (TForge already runs an Ollama
container) means nothing leaves at all. If its review quality is close enough on the benchmark, it is preferred
for sensitive projects; an outside provider is then only used where the masking (2.1–2.3) is proven.

### 2.0 Local model evaluation
- **How:** run the same review tasks with a local model and with an outside model on the public benchmark (1.B.13)
  and on masked TForge code; compare agreement with senior reviewers.
- **Done when:** a written comparison decides which model is used for which project types.

### 2.1 Masking design (approved before building)
- **What is masked, and how:**
  - **Minimum code only:** never whole repositories. Only the function under question and the code it calls or
    is called by, as far as needed to answer one question.
  - **Identifiers:** every variable, function, class, module, route and table name replaced with a stable neutral
    token (`fn_17`, `tbl_3`), using a syntax-aware rewrite (so the code stays valid); the mapping never leaves the
    machine.
  - **Strings:** replaced with typed placeholders that keep only what the review needs (`<URL internal>`,
    `<SQL: UPDATE tbl_3 SET col_1=? WHERE col_2=?>` keeps the shape of a query, not its names).
  - **Comments and docstrings:** removed.
  - **File paths, package names, product, company and customer names:** replaced, using a dictionary built from
    the profile, README, package metadata and a TForge-wide list.
  - **Secrets and personal information:** removed (existing redaction, kept as a last line).
- **Reverse mapping:** the AI's answer refers to tokens; the tool translates them back locally for the report.
- **Done when:** the design is reviewed by the product owner and a senior developer and approved in writing.

### 2.2 Masking built, enforced in code
- **How:** one function builds every outgoing payload; nothing else may call the AI client (enforced by a test
  that searches the code). A payload is refused unless it passed masking and the leak check (2.3).
- **Done when:** there is no code path that sends unmasked text.

### 2.3 Masking proven on real TForge projects
- **How:** automated leak checks on every payload: no original identifier of 4+ characters survives, no string
  literal survives, no path or product name survives, no secret pattern, high-entropy string or personal data
  survives. Canary values planted in test projects must never appear. A sample of dry runs from real TForge
  projects is inspected by a person and signed off.
- **Done when:** 100% of payloads from a test set of real projects pass, and the manual inspection is signed off.

### 2.4 Dry-run inspection page
- **How:** before anything is sent, the exact masked payload can be viewed on a page (and is saved with the
  review), so anyone can see what would leave.

### 2.5 Supplier and legal basis
- **How:** contract with security terms (POPIA s21), transfer basis for processing outside South Africa (s72),
  confirmation that the API does not train on or keep the data (zero retention where offered), region recorded.
  Organisational; owned by TForge, tracked here.

### 2.6 Rules for the AI's part of the review
- The AI never removes a finding and never changes the result.
- Every AI finding must carry evidence the tool can check against the code (where untrusted input enters, the path
  it takes, the line it reaches). Evidence that does not match the code → the finding is marked "needs a human
  check" and never counts on its own.
- The code under review is treated as untrusted input to the AI (it may contain text written to steer the model);
  the reply is forced into a fixed shape and validated.

### 2.7 Measurement
- AI findings are measured exactly like rules: agreement with seniors, false alarms, misses (using the Stage 1
  feedback tools), per risk class.

### 2.8 Unlock procedure
- Who may switch on `CODE_REVIEWER_STAGE2_AI`, for which projects, recorded in the audit log; switched on per
  project only after 2.3 is signed off for that project type.

### 2.9 Stage 2 exit gate
- Masking proven (2.3); AI agreement with seniors at the level the product owner sets; no AI-only conclusion
  accepted without evidence; written sign-off.
