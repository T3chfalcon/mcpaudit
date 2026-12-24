# Development progress

| Phase | Scope | Status | Evidence |
|---|---|---|---|
| 1 | Research, requirements, threat model, architecture | Done | `docs/*.md` |
| 2 | Repository setup and scanning engine | Done | `src/mcpaudit/{core,ingest,engine.py}`, unit/integration tests |
| 3 | Detection rules and fixture library | Done: 53 rules (45 P0 + 8 P1); 9 P1 planned | `src/mcpaudit/rules/`, `tests/rules/`, `docs/DETECTION_RULES.md` |
| 4 | CLI | Done | `src/mcpaudit/cli/`, `src/mcpaudit/reporting/`, `tests/cli/`, `docs/CLI.md` |
| 5 | API and persistence | Not started | |
| 6 | Web dashboard | Not started | |
| 7 | Reporting polish and optional AI explanations | Not started (core report formats delivered in Phase 4) | |
| 8 | Security testing, regression testing, full documentation, Docker | Not started | |

## Test status (end of Phase 4)

* Main suite: `uv run pytest -m "not timing" --cov` → 549 passed, 92% branch coverage.
* Timing suite: `uv run pytest -m timing` → 40 passed (run without coverage, D-24).
* Ruff, ruff format, mypy (strict), bandit, import-linter (2 contracts), pip-audit: clean.

## Open items

* Client formats not verified against current vendor docs: Cursor, Windsurf,
  Codex CLI, Claude Desktop, MCP registry `server.json` (RESEARCH.md §6).
* Planned rules: CFG-009, CFG-013, CFG-015, TOOL-005, TOOL-006, TOOL-008,
  TOOL-010 (needs scan history), AUTH-004 (needs live mode), AUTH-007.
* Live metadata mode (R-1, R-2 in RESEARCH.md) and the advanced-mode gate are
  not implemented. The CLI rejects `--mode live`.
* `db download` is tested against a simulated server only (no network in the
  test suite).
* Docker image, INSTALLATION/TESTING/CONTRIBUTING/SECURITY docs: Phase 8.
