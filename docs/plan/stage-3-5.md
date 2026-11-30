# Stages 3–5 detailed plan

Each starts only when the previous stage is complete and signed off (principle 8).

## Stages 3–4: the tool does the final review

**Goal:** the tool's result is trusted as the final review for agreed project types; people spot-check.

### 3.1 Shadow mode
- **How:** for a defined period, every change is reviewed independently by the tool and by a senior, neither seeing
  the other's result first. Both results are stored side by side.

### 3.2 Agreement metrics
- **How:** per risk class and severity: issues both found, found only by the senior (misses), found only by the
  tool (false alarms or real issues the senior missed, decided by a second senior). Tracked over time; every
  disagreement analysed and, where the tool was wrong, fixed with a benchmark case.

### 3.3 Spot-check process
- **How:** which reviews people still check (for example all internet-facing and personal-data projects, plus a
  random share of the rest), how many, and what happens when a spot-check finds a miss (back to shadow mode for
  that project type).

### 3.4 Final review in production use
- **How:** the tool's result becomes the merge gate in Bitbucket pull requests for agreed project types, with the
  sign-off record from 1.B.9 and the spot-check process.

### 3.5 Exit gate
- Long-run accuracy at or above senior reviewers on the same code, per risk class; management approval in writing.

## Stage 5: AI fixes what the tool finds

**Goal:** the tool proposes fixes, only once trust in its results is complete. Nothing is ever applied
automatically.

### 5.1 Fix proposals
- **How:** a fix is proposed as a change (a branch or pull request), with the finding it addresses, the reason,
  and the test that shows it works. First only for fix types with very high confidence (dependency upgrades,
  parameterised queries, adding a missing login check).

### 5.2 Double review of every fix
- **How:** the tool reviews its own fix (no new findings, all tests pass, benchmark unchanged), then a person
  approves it like any other change.

### 5.3 Fix quality measured
- **How:** accepted, rejected, reworked; problems introduced by fixes tracked as misses.

### 5.4 Start decision
- Management decides when Stage 3–4 results justify starting Stage 5, and for which fix types.
