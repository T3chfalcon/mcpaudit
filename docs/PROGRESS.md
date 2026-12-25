# Development progress

| Phase | Scope | Status | Evidence |
|---|---|---|---|
| 1 | Research, requirements, threat model, architecture | Done | `docs/*.md` |
| 2 | Repository setup and scanning engine | Done | `src/mcpaudit/{core,ingest,engine.py}`, unit/integration tests |
| 3 | Detection rules and fixture library | Done: 54 rules (45 P0 + 9 P1, TOOL-010 added in Phase 5); 8 P1 planned | `src/mcpaudit/rules/`, `tests/rules/`, `docs/DETECTION_RULES.md` |
| 4 | CLI | Done | `src/mcpaudit/cli/`, `src/mcpaudit/reporting/`, `tests/cli/`, `docs/CLI.md` |
| 5 | API and persistence | Done | `src/mcpaudit/{persistence,api}/`, `tests/{api,persistence}/`, `docs/API.md` |
| 6 | Web dashboard | Done | `frontend/`, `src/mcpaudit/api/app.py` (serving), `tests/api/test_dashboard_serving.py`, `docs/DASHBOARD.md` |
| 7 | Reporting polish and optional AI explanations | Not started (core report formats delivered in Phase 4) | |
| 8 | Security testing, regression testing, full documentation, Docker | Not started | |

## Test status (end of Phase 6)

* Python main suite: `uv run pytest -m "not timing" --cov` → 620 passed, 93% branch coverage.
* Timing suite: `uv run pytest -m timing` → 40 passed (run without coverage, D-24).
* Frontend: `npm run typecheck` clean, `npm test` → 27 passed, `npm run build` ok, `npm audit` → 0 vulnerabilities.
* Ruff, mypy (strict), bandit, import-linter (3 contracts), pip-audit: clean.
* Manual check: dashboard served by `mcpaudit serve` and exercised in a browser (every page, comparison, light/dark,
  375 px width, no console errors or CSP violations).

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
