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
| 8 | Security testing, regression testing, full documentation, Docker | Not started | |

## Test status (end of Phase 7)

* Python main suite: 653 passed, 93% branch coverage; timing suite: 40 passed.
* Frontend: typecheck clean, 30 tests passed, build ok, `npm audit` 0 vulnerabilities.
* Ruff, mypy (strict), bandit, import-linter (3 contracts), pip-audit (all extras): clean.
* Manual check: Settings AI section and finding page (AI disabled) in a browser, no console errors.

## Open items

* Client formats not verified against current vendor docs: Cursor, Windsurf,
  Codex CLI, Claude Desktop, MCP registry `server.json` (RESEARCH.md §6).
* Planned rules: CFG-009, CFG-013, CFG-015, TOOL-005, TOOL-006, TOOL-008,
  AUTH-004 (needs live mode), AUTH-007.
* Live metadata mode (R-1, R-2 in RESEARCH.md) and the advanced-mode gate are
  not implemented. The CLI rejects `--mode live`.
* `db download` is tested against a simulated server only (no network in the
  test suite).
* Docker image, INSTALLATION/TESTING/CONTRIBUTING/SECURITY docs: Phase 8.
* The API is single-operator (no accounts/roles). TLS is expected from a reverse
  proxy if it is exposed with a token.
* No schema migration tooling yet. The schema version is checked, and a newer
  database is refused.
* No browser end-to-end test runs in CI (Playwright would need browser downloads); the dashboard is covered by
  component tests with mocked API responses plus the manual browser check.
* AI explanations are tested against a fake client only; no live API call has been made from this repository.
