# Contributing

Thanks for helping. MCPAudit is a security tool, so correctness and safety
come before features.

## Ground rules

* **Never execute, install or contact what is scanned.** No `subprocess`,
  `os.system`, `os.exec*`, `eval`, `exec`, pickle or YAML `load`. Static
  scans make no network calls. Ruff, Bandit, Semgrep, an AST test and runtime
  guards in `tests/conftest.py` all enforce this.
* **Scanned content is untrusted.** Escape it for its destination (terminal,
  HTML, Markdown, logs) and never use it as a file path, command, regex or
  markup.
* **Secrets never leave a detector unmasked.** Evidence goes through the
  `Redactor`. Add a canary assertion when you add a new output path.
* **Deterministic results.** Severity comes from rules, never from AI or
  network data. The same input produces the same report.
* **Honest reporting.** A check that could not run is `skipped` or `error`,
  never `passed`. Do not claim support for a client format that has not been
  verified. Mark it in `docs/RESEARCH.md`.
* **Synthetic test data only.** No real tokens, hosts or personal data in
  fixtures.

## Development setup

```bash
uv sync --locked
(cd frontend && npm ci --ignore-scripts)
```

Before opening a pull request, run the checks in [docs/TESTING.md](docs/TESTING.md).
CI runs the same set. If you change rules or the report model, regenerate the
generated files (`scripts/gen_rule_docs.py`, `scripts/gen_report_schema.py`).

## Changes

* One topic per pull request, with tests. New rules need positive and negative
  cases (see "Adding a rule" in TESTING.md).
* Record non-obvious engineering choices in `docs/DECISIONS.md`. Update
  `docs/THREAT_MODEL.md` when a change affects a mitigation, and update
  `CHANGELOG.md` under "Unreleased".
* Dependencies: add them only when necessary. Keep `uv.lock` /
  `frontend/package-lock.json` committed, use exact npm pins, and avoid
  packages that need install scripts. The engine must not depend on the
  `server` or `ai` extras (import-linter enforces the layering).
* Commit messages: imperative mood, with a short summary line and a body that
  says why.

## Reporting vulnerabilities

Do not open a public issue. See [SECURITY.md](SECURITY.md).
