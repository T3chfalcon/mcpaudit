# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project uses
semantic versioning from its first release.

## [Unreleased]

### Changed (dashboard redesign)
- New design language and application shell: grouped navigation, server and
  vulnerability-database status, mobile drawer, skip link, breadcrumbs, a
  consistent severity language and light and dark themes (docs/UI_REDESIGN.md).
- Overview rebuilt as an operational status page: open results, highest-severity
  results, coverage gaps, tool-definition changes, database freshness and
  14-day activity, all from stored data.
- New pages: Findings (across assessments, filterable, filters kept in the
  URL), History & comparison (input changes separated from result changes),
  Reports.
- Assessment detail shows exactly what was and was not inspected (coverage,
  inputs, input issues, unsupported uploads, limitations). The finding page
  has copyable evidence. The rules library is a catalogue with detail
  alongside.
- Destructive actions use an accessible confirmation dialog.
- Routes renamed (`/new`, `/assessments`, `/compare`); old paths redirect.

### Added
- `GET /api/v1/findings`: read-only findings index across assessments.

### Added (Phase 8: security testing, regression testing, documentation)
- Security-regression suite: Hypothesis fuzzing of configs, tool catalogs and
  arbitrary bytes across every rule and report format; log redaction; a
  baseline planted in the scanned tree; JSON schema validation.
- Published JSON report schema (`mcpaudit/reporting/schema/report.schema.json`)
  with a drift check.
- Redacting log filter on every handler of `mcpaudit serve`.
- Semgrep project rules (`.semgrep.yml`) plus a probe check proving each rule
  fires.
- Dockerfile (multi-stage, hash-locked install, non-root, token required to
  serve) and `.dockerignore`.
- CI jobs: Semgrep, minimal install without extras, Docker build and smoke
  test, report schema drift; actions pinned by commit SHA; Dependabot.
- INSTALLATION, TESTING, CONTRIBUTING and SECURITY documentation.

### Fixed
- Secret tokens glued to preceding text or escape sequences were not masked by
  the final sweep (found by fuzzing).
- Input diagnostics could repeat secrets or control characters from scanned
  keys; they are now redacted and escaped.
- With `MCPAUDIT_API_TOKEN` set, the dashboard page itself required the token
  and could not load to ask for it. The token now guards `/api/` only.
- Directory scans walked hidden tool caches (such as `.import_linter_cache`),
  producing false MCP-SEC-005 indicators; they are now skipped.
- MCP-SEC-005 reported module paths and host names stored under names
  containing "auth", "token" or "secret".
- The data directory could be created as 0775 when `db download` created it
  as a parent; every created directory is now 0700, and an existing data
  directory is tightened.

### Added (Phase 7: reporting and optional AI)
- SARIF 2.1.0 report format (CLI `--format sarif`, API `?format=sarif`,
  dashboard export): stable fingerprints, suppressions, skipped/errored checks
  as notifications, GitHub `security-severity`.
- Optional AI explanations with the Claude API (`mcpaudit[ai]` extra):
  `mcpaudit explain` (finding or scan summary, `--dry-run`,
  `--include-evidence`), API `POST /scans/{id}/explain` and
  `GET /scans/{id}/explanations`, dashboard panels and settings. Off by
  default; sends only rule metadata and severities unless evidence is opted
  in; scanned text fenced as untrusted data; no tools; output escaped, swept
  and labelled advisory; server-side refusal fallback enabled.
- AI settings (`ai_enabled`, `ai_include_evidence`, `ai_model`, `ai_effort`)
  and an explanations table deleted together with its scan.

### Added (Phase 6: web dashboard)
- React + TypeScript + Vite + Tailwind + Recharts dashboard served by
  `mcpaudit serve` from the same origin: Overview, New scan, Scan results,
  Finding details, Scan history with comparison, Rule library, Settings.
- Strict CSP for dashboard pages (`script-src 'self'`, no inline code), token
  prompt kept in session storage, downloads via fetch, hash routing, static
  files confined to the build directory.
- Frontend tests (Vitest + Testing Library) and a CI job (type-check, tests,
  build, `npm audit`).

### Changed
- Unknown `/api/...` paths return JSON 404 instead of falling through.

### Added (Phase 5: API and persistence)
- SQLite scan history (SQLAlchemy 2.x) shared by the CLI and the API: redacted
  results, findings index, tool-definition hashes, settings (retention). The
  file is 0600, `secure_delete` is on, WAL journaling is used, and the schema
  version is checked.
- MCP-TOOL-010: tool definition changed since the previous scan of the same
  project (rug-pull detection). Skipped on a project's first scan.
- CLI: `history list|compare|delete|purge`, `serve`. `--fail-on-new` for CI
  comparisons.
- Local HTTP API (`mcpaudit serve`, optional `server` extra): uploads,
  server-side directory scans confined to configured roots, scans, findings,
  report downloads, comparison, rules, overview statistics, settings, purge.
- API security: loopback bind by default, token mandatory off-loopback, Host
  allow-list, CSRF header plus Origin check, no CORS, streamed body limit,
  upload limits, concurrency limit, security headers, validation errors
  without input echo, no CDN-loaded docs UI.

### Changed
- CLI saved scans moved from per-scan JSON files to the history database
  (`report <id>` still accepts a JSON report path).

### Added (Phase 4: CLI)
- `mcpaudit` command with `scan`, `report`, `rules list`, `rules show`,
  `db status`, `db import`, `db download` and `version`.
- Stable exit codes for CI/CD (0/1/2/3/130), `--fail-on` gate, `--strict`.
  An empty scan exits 3 unless `--allow-empty` is given.
- Terminal output that separates findings, indicators (`*`), observations,
  suppressed results, skipped checks, checks that could not be performed,
  input problems and unrecognised files. `--verbose` adds evidence and
  remediation; `--quiet` prints one line.
- JSON, Markdown and HTML reports (self-contained, no scripts, strict CSP),
  reproducible with `SOURCE_DATE_EPOCH` and `--scan-id`.
- Saved scans (redacted, 0600) and `mcpaudit report` to re-render them.
- `--client-format` override for `mcpServers` maps, category/rule selection,
  baselines, exclude globs.
- Offline OSV import from a zip, directory or JSON file. The snapshot date is
  derived from record timestamps.
- `db download` from the documented OSV bucket: HTTPS only, pinned host, no
  redirects, size and time limits.
- Engine: progress callback, explicit client-format override, reporting of
  unrecognised files.

### Added (Phases 1–3)
- Design documents: requirements, research, threat model, architecture,
  decisions.
- Engine: safe discovery and parsing, adapters for supported client formats,
  deterministic scoring, layered redaction, baselines.
- 53 detection rules (CFG, SEC, TOOL, INJ, DEP, TRN, AUTH) with positive and
  negative tests, offline OSV store, generated rule catalogue.
