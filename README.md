# MCPAudit

Deterministic security auditing for Model Context Protocol (MCP) server
configurations, tool definitions, dependencies and server metadata.

MCPAudit reads MCP client configs (Claude Desktop, Claude Code / `.mcp.json`,
VS Code, Cursor, Windsurf, Codex, Cline), tool/resource/prompt metadata,
`server.json`, npm/PyPI manifests and OAuth metadata. It reports
security-relevant conditions with evidence, severity rationale and remediation.
It never executes, installs or contacts anything it scans.

> **Status: Phase 7 (reporting and optional AI).** Engine, 54 detection rules,
> JSON/Markdown/HTML/SARIF reports, the `mcpaudit` CLI, SQLite scan history
> with comparison and rug-pull detection, a hardened local HTTP API, a web
> dashboard and optional, off-by-default AI explanations are implemented and
> tested. Not yet built: live metadata mode, Docker packaging and the full
> release documentation (Phase 8). Cursor, Windsurf and Codex config formats are supported but
> **not verified** against current vendor documentation (see
> [docs/RESEARCH.md](docs/RESEARCH.md) §6).

## Install

Requires Python 3.12+. MCPAudit is not published to PyPI yet. Install from a
checkout:

```bash
uv tool install .        # or: pipx install .   or: pip install . (in a virtualenv)
mcpaudit version
```

Development:

```bash
uv sync --locked
uv run pytest -m "not timing"   # main suite
uv run pytest -m timing         # ReDoS / performance budgets (run without coverage)
(cd frontend && npm ci --ignore-scripts && npm test && npm run build)
```

Linux and macOS are supported. Docker packaging is planned for Phase 8.

## Quick start

```bash
mcpaudit scan ~/.claude.json                 # one config file
mcpaudit scan .                              # a project directory
mcpaudit scan . -v                           # evidence, rationale, remediation
mcpaudit scan . -f html -o mcpaudit.html     # report file (also json, markdown, sarif)
mcpaudit db import npm-all.zip               # enable known-vulnerability checks (offline)
mcpaudit rules show MCP-INJ-004
mcpaudit history compare <old-scan> <new-scan>
mcpaudit explain <scan-id> --dry-run         # optional AI explanation; see docs/AI.md
pip install '.[server]' && mcpaudit serve    # dashboard + API on http://127.0.0.1:8765
```

The dashboard must be built once from a checkout (`cd frontend && npm ci --ignore-scripts && npm run build`);
see [docs/DASHBOARD.md](docs/DASHBOARD.md).

Exit codes: `0` pass, `1` results at or above `--fail-on` (default high), `2`
usage error, `3` scan could not be completed (including "nothing scannable"),
`130` interrupted. Full reference: [docs/CLI.md](docs/CLI.md).

## Principles

* Static analysis never proves exploitability. Results are classified as
  **findings** (condition confirmed in the artifact), **indicators**
  (heuristic, needs manual validation) or **observations**. Skipped checks are
  always reported and never counted as passed. A missing vulnerability
  database means MCP-DEP-001 is reported as skipped.
* Scanned content is untrusted data. MCPAudit never executes, installs or
  invokes anything it scans, and makes no network calls except the explicit
  `mcpaudit db download`.
* Severity comes from deterministic rules. The optional AI integration only
  explains results, sends nothing from scanned files unless asked, and is off
  by default.
* Secrets are masked in every output.

## Documentation

| Document | Contents |
|---|---|
| [docs/CLI.md](docs/CLI.md) | Commands, options, exit codes, examples, data locations |
| [docs/API.md](docs/API.md) | HTTP API: security model, configuration, endpoints |
| [docs/DASHBOARD.md](docs/DASHBOARD.md) | Web dashboard: build, pages, security |
| [docs/AI.md](docs/AI.md) | Optional AI explanations: what is sent, prompt-injection handling, setup |
| [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md) | Generated rule catalogue: 54 rules with logic, limitations and test counts; 8 planned |
| [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) | Scope, result classification, requirements, definition of done |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, pipeline, contracts, scoring, redaction |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What MCPAudit detects (and doesn't), and threats to MCPAudit itself |
| [docs/RESEARCH.md](docs/RESEARCH.md) | MCP protocol facts (2026-07-28), client formats and their verification status |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Engineering decisions |
| [docs/PROGRESS.md](docs/PROGRESS.md) | Phase-by-phase development progress |
| [CHANGELOG.md](CHANGELOG.md) | Changes |
