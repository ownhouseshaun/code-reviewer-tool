# Extending code-reviewer

The reviewer is built so new checks can be added without touching the core. Every change must keep the
test suite green, and every new rule needs a planted example that proves it fires.

## Add a Semgrep rule (most new checks)

1. Add the rule to a file in `src/code_reviewer/rules/semgrep/` (any `.yml` there is loaded).
   Give it an id starting `TF-`, and `metadata.tforge-severity`, `category`, `why` and `fix`.
2. Plant an example of the flaw in `tests/fixtures/vulnerable_app/`.
3. Add the rule id to `PLANTED` in `tests/test_review.py`. A test fails if any `TF-` rule has no planted example.
4. Run `pytest`. Add a line to `CHANGELOG.md`.

## Add a scanner (a new tool)

1. Create a class in `src/code_reviewer/scanners/` that subclasses `Scanner`:
   set `name`, `covers` and `tool` (the executable, or `None` for built-in), and implement `scan(root)`
   returning a `ScannerResult` with `Finding`s.
2. Register it in `scanners/__init__.py` → `default_scanners()`.
3. If the tool is missing it reports NOT RUN; if it crashes it reports FAILED and the review fails. Don't
   catch errors yourself in a way that hides them.
4. Install the tool in the `Dockerfile`, add a test, add a `CHANGELOG.md` line.
5. If the review must never pass without it, add its name to `REQUIRED_SCANNERS` in `report.py`.

## Add a policy

Put the approved document in `policies/tforge/` (or `laws/`, `frameworks/`) and update `policies/README.md`.
Rules that depend on it reference its clause ID in `metadata.references`.

## Versions and compatibility

- `code_reviewer.__version__` follows semantic versioning: new checks bump the minor version; anything that
  changes the report format or the exit codes bumps the major version.
- `report.json` carries `schema_version`. Tools that read the report must check it.
- Pin scanner versions in `pyproject.toml` / `Dockerfile` and upgrade them deliberately, with a test run
  against the fixture before and after.
- Moving from GitHub to Bitbucket only changes `.github/workflows/ci.yml` (replace with
  `bitbucket-pipelines.yml`). Nothing else depends on GitHub.

## Add a project-profile check

Profile fields are read in `profile.py`. Checks that depend on them live in
`scanners/dataflows.py` (`profile_checks`) or take the profile in their constructor
(`default_scanners(..., profile)`). Document the field in `docs/profile.md` and add a test in
`tests/test_profile.py`.

## Outputs

The plain summary is written by `summary.py` and must contain no code. The technical report is
`report.py`; worked fix examples are in `fixes.py`, keyed by rule ID.
