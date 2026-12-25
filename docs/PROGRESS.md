# Development progress

| Phase | Scope | Status | Evidence |
|---|---|---|---|
| 1 | Research, requirements, threat model, architecture | Done | `docs/*.md` |
| 2 | Repository setup and scanning engine | Done | `src/mcpaudit/{core,ingest,engine.py}`, unit/integration tests |
| 3 | Detection rules and fixture library | Done: 54 rules (45 P0 + 9 P1, TOOL-010 added in Phase 5); 8 P1 planned | `src/mcpaudit/rules/`, `tests/rules/`, `docs/DETECTION_RULES.md` |
| 4 | CLI | Done | `src/mcpaudit/cli/`, `src/mcpaudit/reporting/`, `tests/cli/`, `docs/CLI.md` |
| 5 | API and persistence | Done | `src/mcpaudit/{persistence,api}/`, `tests/{api,persistence}/`, `docs/API.md` |
| 6 | Web dashboard | Done | `frontend/`, `src/mcpaudit/api/app.py` (serving), `tests/api/test_dashboard_serving.py`, `docs/DASHBOARD.md` |
| 7 | Reporting polish and optional AI explanations | Done | `src/mcpaudit/reporting/sarif_report.py`, `src/mcpaudit/ai/`, `tests/ai/`, `docs/AI.md` |
| 8 | Security testing, regression testing, full documentation, Docker | Done | `tests/security/`, `.semgrep.yml`, `Dockerfile`, `.github/`, `docs/{INSTALLATION,TESTING}.md`, `CONTRIBUTING.md`, `SECURITY.md` |

## Test status (end of Phase 8)

* Python main suite: 683 passed, 93.5% branch coverage. Timing suite: 40 passed.
* Frontend: typecheck clean, 30 tests passed, build ok, `npm audit` 0 vulnerabilities.
* Ruff, mypy (strict, 63 files), Bandit, import-linter (3 contracts), pip-audit (all extras): clean.
* Semgrep project rules: 0 findings, and all 10 rules fire on the probe.
* Docker image (181 MB) built and smoke-tested: runs as UID 10001; scans a read-only
  mount with `--network none`; refuses to serve without a token (exit 2); with a token,
  the API returns 401/200 as expected, a bad Host header gets 400, the dashboard loads
  and the token prompt works in a browser, and access logs are redacted with no
  formatter errors.
* Generated rule catalogue and report schema are current.

## Definition of done (REQUIREMENTS.md §5)

| Criterion | Status | Evidence |
|---|---|---|
| CLI works independently | Met | `tests/security/test_minimal_install.py`; CI `minimal-install` job (plain `pip install .`) |
| Static scans work on real configs | Met for verified formats | Fixtures per format; Cursor, Windsurf, Codex, Claude Desktop and `server.json` remain **unverified** against vendor docs (RESEARCH.md §6) |
| Rules have positive/negative tests | Met | `tests/rules/`, test counts per rule in DETECTION_RULES.md |
| Reports reproducible | Met | `SOURCE_DATE_EPOCH`/`--scan-id` tests in `tests/cli/`, SARIF determinism test |
| Secrets redacted | Met | Canary tests across terminal, every report format, DB, API, AI payloads, logs and fuzzed input |
| Malformed input does not crash | Met | `tests/unit/` malformed fixtures; Hypothesis fuzzing of configs, catalogs and arbitrary bytes |
| Dashboard works | Met, with a gap | Component tests, build, API serving tests, manual browser checks (Phases 6–8, including the token flow in the container). The planned Playwright smoke test was **not** added (no browser download in CI) |
| No dependency on Claude | Met | AI is an optional extra; minimal-install test and CI job |
| Documentation complete | Met | README, INSTALLATION, ARCHITECTURE, THREAT_MODEL, DETECTION_RULES, TESTING, CONTRIBUTING, SECURITY, CHANGELOG |
| CI passes | **Not yet verified** | The workflow has not run on GitHub: the repository has not been pushed. All of its steps were run locally, except the GitHub-hosted runners themselves |
| No scan executes untrusted commands | Met | AST ban test, Semgrep rules (proven to fire), ruff banned API, Bandit, runtime guards in every test |

## Open items

* Client formats not verified against current vendor docs: Cursor, Windsurf,
  Codex CLI, Claude Desktop, MCP registry `server.json` (RESEARCH.md §6).
* Planned rules: CFG-009, CFG-013, CFG-015, TOOL-005, TOOL-006, TOOL-008,
  AUTH-004 (needs live mode), AUTH-007.
* Live metadata mode (R-1, R-2 in RESEARCH.md) and the advanced-mode gate are
  not implemented. The CLI rejects `--mode live`.
* `db download` is tested against a simulated server only (no network in the
  test suite).
* Container base images are pinned by tag, not digest (D-58).
* No SBOM is produced yet (T-16).
* The API is single-operator (no accounts/roles). TLS is expected from a reverse
  proxy if it is exposed with a token.
* No schema migration tooling yet. The schema version is checked, and a newer
  database is refused.
* No browser end-to-end test runs in CI (Playwright would need browser downloads); the dashboard is covered by
  component tests with mocked API responses plus the manual browser check.
* AI explanations are tested against a fake client only; no live API call has been made from this repository.
