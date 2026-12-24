# MCPAudit

Deterministic security auditing for Model Context Protocol (MCP) server
configurations, tool definitions, dependencies and server metadata.

> **Status: Phase 3 (detection rules).** The scanning engine, safe ingestion,
> input adapters and 53 detection rules exist and are tested (every rule has
> positive and negative cases). There is **no CLI yet** (Phase 4); the engine
> is used as a Python library for now.

Development setup (needs [uv](https://docs.astral.sh/uv/)):

```bash
uv sync --locked
uv run pytest -m "not timing"   # fast suite
uv run pytest -m timing         # ReDoS / performance budgets (no coverage)
```

## Design documents

| Document | Contents |
|---|---|
| [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) | Scope, result classification, functional and non-functional requirements, definition of done |
| [docs/RESEARCH.md](docs/RESEARCH.md) | MCP protocol facts (2026-07-28 revision), client config formats, attack classes, with sources |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What MCPAudit detects (and doesn't), and threats to MCPAudit itself |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, scan pipeline, data model and rule contracts, scoring formula, redaction, live client, API, DB |
| [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md) | Generated rule catalogue: 53 implemented rules with logic, limitations and test counts; 9 planned |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Engineering decisions for ambiguous requirements |

## Principles

* Static analysis never proves exploitability. Results are classified as
  **findings** (condition confirmed in the artifact), **indicators**
  (heuristic, needs manual validation) or **observations**, and skipped
  checks are always reported.
* Scanned content is untrusted data. MCPAudit never executes, installs or
  invokes anything it scans.
* Severity comes from deterministic rules. The optional AI integration only
  explains results.
