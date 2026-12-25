# MCPAudit HTTP API

A local, single-operator HTTP API over the same engine, rules, reports and scan
history as the CLI. It backs the dashboard planned for Phase 6. It needs the
optional server dependencies:

```bash
pip install '.[server]'          # FastAPI, uvicorn, python-multipart
mcpaudit serve                   # http://127.0.0.1:8765/api/v1
```

## Security model

| Control | Behaviour |
|---|---|
| Bind address | `127.0.0.1` by default. `mcpaudit serve --host` with a non-loopback address **refuses to start** unless `MCPAUDIT_API_TOKEN` is set (24+ characters) |
| Authentication | With a token configured, every `/api/` endpoint except `GET /api/v1/health` needs `Authorization: Bearer <token>` (constant-time comparison). The dashboard's static files (no data) load without it so the page can ask for the token |
| DNS rebinding | Requests whose `Host` header is not `127.0.0.1`, `localhost`, `[::1]` or a host listed in `MCPAUDIT_ALLOWED_HOSTS` get 400 |
| CSRF | `POST`/`PUT`/`DELETE` need the header `X-MCPAudit-Request: 1`. A custom header forces a CORS preflight, and the API never grants CORS. An `Origin` header, if sent, must name an allowed host |
| Uploads | At most 20 files of 5 MiB each. The body size is enforced while streaming. Only `.json`, `.jsonc`, `.toml` and `requirements*.txt` are scanned; anything else is reported back as unsupported. File names are reduced to a sanitised base name, and nothing is written to disk |
| Directory scans | Disabled unless `MCPAUDIT_SCAN_ROOTS` is set (`name=/abs/path;…`). Paths are relative to a named root; `..`, absolute paths and symlinks that resolve outside the root are refused |
| Concurrency | At most `MCPAUDIT_MAX_CONCURRENT_SCANS` (default 2) scans at once; further requests get 429 |
| Responses | `Content-Security-Policy: default-src 'none'`, `nosniff`, `no-referrer`, `DENY` framing, `Cache-Control: no-store`. No `Server` header. Proxy headers are ignored |
| Errors | Validation errors never echo submitted values (FastAPI's `input` field is removed); internal errors return a generic message |
| Data | Stored results are redacted (the same JSON as the `json` report). The DB file is 0600 and `secure_delete` is on |
| Docs UI | Swagger and ReDoc are disabled (they load scripts from a CDN). The schema is at `/api/v1/openapi.json` |

Multi-user accounts and roles are out of scope (DECISIONS D-07). Do not expose
the API to untrusted networks; with a token, put it behind TLS.

## Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `MCPAUDIT_HOME` | `$XDG_DATA_HOME/mcpaudit` or `~/.local/share/mcpaudit` | Data directory |
| `MCPAUDIT_DB` | `<home>/mcpaudit.db` | Scan history database (shared with the CLI) |
| `MCPAUDIT_OSV_DIR` | `<home>/osv` | Vulnerability database (reloaded automatically after `mcpaudit db import`) |
| `MCPAUDIT_API_TOKEN` | unset | Bearer token. Required for non-loopback binds |
| `MCPAUDIT_ALLOWED_HOSTS` | (loopback names) | Extra exact host names, comma-separated |
| `MCPAUDIT_SCAN_ROOTS` | unset (directory scans off) | `name=/abs/path;name2=/abs/path2` |
| `MCPAUDIT_MAX_CONCURRENT_SCANS` | `2` | 1–16 |
| `MCPAUDIT_DB_SYNCHRONOUS` | `NORMAL` | SQLite durability: `FULL`, `NORMAL` or `OFF` |

## Endpoints (`/api/v1`)

| Method | Path | Notes |
|---|---|---|
| GET | `/health` | `{"status":"ok"}`, no auth |
| GET | `/version` | Scanner version and rule count |
| POST | `/scans` | Multipart: `files` (repeat), optional `project_id`, `categories` (repeat), `client_format`, `fail_on` (`critical`…`info`, `none`). 201 → `{scan, gate, unsupported_files}` |
| POST | `/scans/directory` | JSON `{"root", "path", "project_id"?, "categories"?, "client_format"?, "fail_on"?}` |
| GET | `/scans` | `?project_id&limit(1-500)&offset`. Newest first |
| GET | `/scans/{id}` | Full redacted result (report JSON schema) |
| DELETE | `/scans/{id}` | 204 |
| GET | `/scans/{id}/findings` | `?severity` (repeat) `&kind&rule_id&include_suppressed` |
| GET | `/findings` | Findings across stored assessments (redacted index rows). `?scope=latest\|all` (default `latest`: each project's most recent scan), `severity`, `kind`, `confidence`, `category` (each repeatable), `rule_id`, `project_id`, `scan_id`, `include_suppressed` (default false), `sort=severity\|newest\|rule`, `limit` (1–500), `offset` → `{total, limit, offset, scope, findings}` |
| GET | `/scans/{id}/findings/{finding_id}` | Finding plus its rule's metadata |
| GET | `/scans/{id}/report` | `?format=json\|markdown\|html\|sarif` as a download. The HTML report carries its own CSP |
| POST | `/scans/{id}/explain` | Optional AI explanation, JSON `{"finding_id": "MCPA-…" \| null}`. 403 unless enabled in settings; 503 without the `ai` extra; 429 if two are already running. See [AI.md](AI.md) |
| GET | `/scans/{id}/explanations` | Stored AI explanations (`?finding_id`) |
| GET | `/compare` | `?base&head` → `{new, resolved, unchanged}` |
| GET | `/rules`, `/rules/{id}` | `?category` (repeat) |
| GET | `/stats/overview` | Totals, latest scan per project, open findings, recent scans, risk trend. All computed from stored scans; empty when nothing has been scanned |
| GET / PUT | `/settings` | `{"retention_days": 1–3650 \| null, "ai_enabled", "ai_include_evidence", "ai_model", "ai_effort"}` plus read-only scan roots, vulnerability-data status, limits and AI status (SDK installed, whether `ANTHROPIC_API_KEY` is set — never its value) |
| POST | `/maintenance/purge` | Apply retention now (also runs after every scan) |

### Example (synthetic fixture)

```bash
curl -s -H 'X-MCPAudit-Request: 1' \
     -F project_id=demo \
     -F files=@tests/fixtures/library/suspicious/.mcp.json \
     -F files=@tests/fixtures/library/suspicious/tools.json \
     http://127.0.0.1:8765/api/v1/scans
```

```json
{"scan": {"scan_id": "f3efdaf7-…", "project_id": "demo", "risk_rating": "critical", "...": "..."},
 "gate": {"fail_on": "high", "passed": false, "failing_results": 14},
 "unsupported_files": []}
```

## Scan history and MCP-TOOL-010

Every scan (CLI or API) is stored with SHA-256 hashes of each tool's definition.
The next scan of the same `project_id` is compared with the most recent earlier
scan that recorded tools. Changed definitions are reported as MCP-TOOL-010
(Medium), and new tools on a known server at Low. The first scan of a project
reports the check as skipped.
