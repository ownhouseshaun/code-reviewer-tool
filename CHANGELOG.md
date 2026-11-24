# Changelog

## 0.2.0 (2026-11-24)
- First real-project test (AEGIS) drove these fixes:
  - 9 JavaScript/TypeScript rules; report names languages that have no rules yet
  - JS SQL rule now tracks request data to the query (taint), so safe allow-listed queries are not flagged
  - Obvious secret false alarms (placeholder values, detection regexes) are set aside and listed, never hidden
  - Semgrep evidence read from the file (Semgrep OSS now hides it)
  - Missing JS lock file is a finding; Bandit "audit" hints are LOW; duplicate Bandit/Semgrep findings merged

## 0.1.0 (2026-11-24)
- Phase 1: `code-reviewer scan`, scanners for secrets, Semgrep (9 TForge rules), Bandit, pip-audit,
  npm audit, Trivy and project hygiene; Markdown/HTML/JSON/SARIF reports; gate; baseline and exclusions.
