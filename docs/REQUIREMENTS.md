# MCPAudit — Requirements

Status: Phase 1 baseline (2026-12-24). IDs are stable; later phases cite
them in tests (`@pytest.mark.req("FR-SCAN-03")`) so coverage can be traced.

Keywords: **MUST** = release blocker for v0.1; **SHOULD** = planned for v0.1,
may slip with a documented reason; **MAY** = later.

## 1. Scope

MCPAudit is a **deterministic security assessment engine** for Model Context
Protocol servers and client configurations, with a CLI, a local web
dashboard and reports.

### Goals
1. Find security weaknesses in MCP configurations, tool definitions,
   dependency declarations and server metadata, with evidence and
   remediation.
2. Produce reproducible, explainable results: the same input and the same
   rule set give the same findings, severities and IDs.
3. Be safe to point at hostile input.

### Non-goals (v0.1)
* Proving exploitability. Static findings describe *conditions present in an
  artifact*, never "this server is exploitable".
* Executing, installing or invoking any scanned server, package or tool.
* Runtime protection, proxying or blocking of MCP traffic.
* Multi-tenant SaaS operation. v0.1 is a single-operator local tool.
* Replacing a manual review. Heuristic results are leads for one.

### Personas
* **Security engineer:** audits a team's MCP setup, needs evidence,
  severity rationale and exportable reports.
* **Developer:** runs MCPAudit in CI on a repository with `.mcp.json` or
  `.vscode/mcp.json`, needs low false positives and CI exit codes.
* **Server author:** checks their tool definitions for poisoning-style
  wording or weak schemas before publishing.

## 2. Result classification

Every result has exactly one **kind**:

| Kind | Meaning | Example |
|---|---|---|
| `finding` | Deterministic check confirmed the condition **exists in the artifact**. | Plaintext GitHub token in `env`. |
| `indicator` | Heuristic match that **needs manual validation**. | Tool description says "do not tell the user". |
| `observation` | Informational, no weakness asserted. | Server uses stdio transport. |

Separately, every (rule × target) pair gets a **check status**:
`passed`, `failed`, `skipped` (with reason), `not_applicable`, `error`
(with sanitised reason). Reports MUST list skipped and errored checks so
the absence of findings is never mistaken for full coverage.

## 3. Functional requirements

### 3.1 Input and ingestion (FR-IN)
- **FR-IN-01 MUST** Accept a single file or a directory.
- **FR-IN-02 MUST** Detect format by content structure. Supported v0.1
  formats: JSON and JSONC MCP client configs (shapes in RESEARCH.md §6),
  Codex TOML config, `server.json`, `tools/list` / `resources/list` /
  `prompts/list` JSON documents, `package.json`, `package-lock.json`
  (v2/v3), `requirements*.txt`, `pyproject.toml`.
- **FR-IN-03 MUST** Report duplicate JSON object keys (parser-differential
  risk) instead of silently taking the last value.
- **FR-IN-04 MUST** Treat malformed input as a per-file diagnostic, never a
  crash. Scanning continues with other files.
- **FR-IN-05 MUST** Directory walking: regular files only (no FIFOs,
  devices or sockets), symlinks not followed by default, never leave the
  scan root, default excludes (`.git`, `node_modules`, `.venv`, `venv`,
  `__pycache__`, `dist`, `build`, hidden tool caches; full list in CLI.md),
  configurable include/exclude globs.
- **FR-IN-06 MUST** Enforce limits (defaults, configurable down and, within
  hard caps, up): file size 5 MiB, total bytes 100 MiB, file count 10,000,
  directory depth 32, JSON nesting depth 64, string length 1 MiB.
  Exceeding a limit produces a `skipped` check with the reason.
- **FR-IN-07 MUST** Decode text as UTF-8 (BOM tolerated). Invalid encoding
  is a diagnostic.
- **FR-IN-08 MAY** YAML configs, through a safe loader only (deferred,
  D-02).

### 3.2 Normalisation (FR-NM)
- **FR-NM-01 MUST** Convert every supported client format into one
  normalised model (`ServerDefinition`, `ToolDefinition`,
  `DependencyManifest`, …), with JSON-Pointer locations back to the source.
- **FR-NM-02 MUST** Infer transport: `command` present → stdio;
  `url`/`serverUrl` with `type` `http` or no type → Streamable HTTP;
  `type: sse` → legacy HTTP+SSE. Ambiguous → `unknown` plus an observation.
- **FR-NM-03 MUST** Classify environment and header values as
  *literal*, *reference* (`${VAR}`, `${VAR:-x}`, `${input:id}`, `${env:X}`,
  `$VAR`, `%VAR%`) or *empty*. References are never treated as secrets.

### 3.3 Detection (FR-DET)
- **FR-DET-01 MUST** Implement the rule categories in DETECTION_RULES.md:
  configuration (CFG), secrets (SEC), tool permissions (TOOL), prompt
  injection heuristics (INJ), dependencies and supply chain (DEP),
  transport (TRN), authorization (AUTH).
- **FR-DET-02 MUST** Each rule declares metadata: ID, title, category, kind,
  default severity, default confidence, applicable artifact types and
  transports, detection logic summary, limitations, remediation,
  references, CWE where one fits.
- **FR-DET-03 MUST** Rules are pure functions of normalised input plus
  read-only context. No I/O, no network, no subprocess, no clock.
- **FR-DET-04 MUST** Severity modifiers are declared in rule metadata,
  applied deterministically and recorded on the finding
  (`severity_rationale`).
- **FR-DET-05 MUST** Capabilities alone are not vulnerabilities: TOOL rules
  weigh schema constraints, annotations, scope arguments and combinations.
- **FR-DET-06 MUST** Rules for HTTP authorization do not apply to stdio
  servers.
- **FR-DET-07 MUST** Every rule has ≥1 positive test, ≥1 negative test and a
  written limitations section.
- **FR-DET-08 MUST** Suppression via a baseline file (finding fingerprint +
  mandatory justification + optional expiry). Suppressed results stay in
  JSON reports, marked as suppressed.

### 3.4 Findings (FR-F)
Every finding MUST carry: `id` (stable fingerprint), `rule_id`, `title`,
`description`, `kind`, `severity`, `severity_rationale`, `confidence`,
`evidence` (redacted), `location` (file, JSON Pointer, line/column when
known), `affected` (server/tool/package name), `impact`, `remediation`,
`references`, `detected_at`.

### 3.5 Scoring (FR-SC)
- **FR-SC-01 MUST** Severities: Critical, High, Medium, Low, Informational.
- **FR-SC-02 MUST** Severity is set only by rule metadata and declared
  modifiers. AI never sets or changes severity.
- **FR-SC-03 MUST** Scan risk score and rating use the published formula in
  ARCHITECTURE.md §7. The formula version is recorded in each report.
- **FR-SC-04 MUST** Heuristic indicators are capped at High (D-10).

### 3.6 Scan modes (FR-MODE)
- **FR-MODE-01 MUST** *Static*: files only. No network, no execution.
- **FR-MODE-02 SHOULD** *Live metadata*: connect only to explicitly
  supplied HTTPS MCP endpoints and call only allow-listed read-only
  discovery methods (`tools/list`, `resources/list`,
  `resources/templates/list`, `prompts/list`, plus revision-specific
  discovery). Never `tools/call`, `resources/read`, `prompts/get`, or any
  other method. stdio servers are never launched (D-03).
- **FR-MODE-03 MUST** Live mode egress guard: resolve DNS once, refuse
  private, loopback, link-local, CGNAT, multicast, reserved, ULA and
  metadata addresses (including encoded forms such as decimal, octal and
  IPv4-mapped IPv6), pin the connection to the checked IP, no redirects,
  no proxy from environment, connect timeout 5 s, read timeout 10 s, total
  30 s per target, max 20 requests and 2 MiB per response, max 10 pages.
- **FR-MODE-04 MUST** Private or loopback targets are allowed only by an
  explicit operator CLI flag (`--allow-private-targets`). They are never
  allowed through the web API unless an operator server setting enables
  them.
- **FR-MODE-05 MUST** *Advanced*: a plug-in framework for future active
  tests. Disabled by default. Enabling requires (a) a config flag,
  (b) a per-run authorisation statement naming the target, and (c) an
  isolation check. v0.1 ships the gating and interfaces only, **no active
  tests**. Documentation states this plainly.

### 3.7 CLI (FR-CLI)
- **FR-CLI-01 MUST** `mcpaudit scan <path> [--format text|json|html|markdown]
  [--output FILE] [--fail-on SEVERITY] [--baseline FILE] [--mode static|live]
  [--no-color] [--quiet]`, `mcpaudit rules list [--category]`,
  `mcpaudit rules show <ID>`, `mcpaudit version`,
  `mcpaudit db update|status` (vulnerability data).
- **FR-CLI-02 MUST** Exit codes: `0` no unsuppressed results at or above
  `--fail-on` (default `high`); `1` such results exist; `2` usage error;
  `3` scan could not complete (fatal error). Partial coverage (skipped or
  errored checks) does not change 0/1 but is printed. `--strict` turns any
  errored check into exit 3.
- **FR-CLI-03 MUST** Coloured severities, progress indicator on TTY only,
  summary table. Scanned content is escaped (control and ANSI sequences
  neutralised) before printing.
- **FR-CLI-04 MUST** The CLI works without the web server, database or AI
  extras installed.

### 3.8 API and persistence (FR-API)
- **FR-API-01 MUST** FastAPI service with endpoints for scans (create from
  upload, list, get, delete, compare), findings, rules, reports (export) and
  settings.
- **FR-API-02 MUST** SQLite through SQLAlchemy ORM / Core with bound
  parameters only. Only redacted data is stored.
- **FR-API-03 MUST** Data retention setting (days) with purge job/command.
- **FR-API-04 MUST** Bind to 127.0.0.1 by default. Binding to another
  address requires an API token (refuse to start otherwise). Host-header
  allow-list against DNS rebinding. No permissive CORS.
- **FR-API-05 MUST** Uploads: max 5 MiB per file, 20 files per scan, JSON /
  TOML / TXT content only (validated by parsing, not by extension or MIME
  type), server-generated storage names, no archives (D-04).
- **FR-API-06 SHOULD** Server-side directory scans only inside
  operator-configured roots (`MCPAUDIT_SCAN_ROOTS`). Disabled when unset
  (D-05).

### 3.9 Dashboard (FR-UI)
Pages: Overview, New Scan, Scan Results, Finding Details, Rule Library,
Scan History (with comparison and export), Settings. Data comes only from
the API. Empty states say "no scans yet". The UI shows no sample or
invented numbers. No `dangerouslySetInnerHTML`.

### 3.10 Reporting (FR-REP)
- **FR-REP-01 MUST** JSON (schema-versioned, JSON Schema published), HTML
  (self-contained, no scripts, strict CSP), Markdown.
- **FR-REP-02 MUST** Each report has: project identifier, scan ID,
  timestamp, scanner version, rule-set version, scoring formula version,
  scan mode, rules executed, checks skipped/errored with reasons, findings,
  severity summary, limitations, remediation summary, vulnerability-data
  timestamp/staleness.
- **FR-REP-03 MUST** Reproducible: with `SOURCE_DATE_EPOCH` and
  `--scan-id` set, two runs over the same input produce byte-identical
  JSON and Markdown.
- **FR-REP-04 MUST** No secret value appears in any report. A test scans
  all fixtures and asserts no dummy-secret string appears in any output.
- **FR-REP-05 MAY** SARIF output for GitHub code scanning. *(Implemented in Phase 7.)*

### 3.11 Optional AI (FR-AI)
- **FR-AI-01 MUST** Opt-in Claude API integration for explanations,
  plain-language summaries and remediation suggestions.
- **FR-AI-02 MUST** Default payload: rule metadata, title, severity, kind,
  affected component name. Evidence only if the operator enables
  `ai.include_redacted_evidence`. Never raw files, never unredacted values.
- **FR-AI-03 MUST** AI output is displayed as separate, labelled text. It
  never creates, removes or edits findings or severities.
- **FR-AI-04 MUST** Scanned content placed in prompts is delimited and
  declared untrusted. The model gets no tools.
- **FR-AI-05 MUST** Everything works without the `ai` extra or an API key.

### 3.12 Vulnerability data (FR-VDB)
- **FR-VDB-01 MUST** Offline OSV snapshot for npm and PyPI, fetched only by
  explicit `mcpaudit db update`. Scans do not contact OSV by default.
- **FR-VDB-02 MUST** Record snapshot timestamp. Older than 7 days → results
  marked `stale` in reports. Missing → DEP vulnerability check `skipped`.
- **FR-VDB-03 MUST** Tests use a controlled offline fixture dataset.

## 4. Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-SEC-01 | No code path in the `mcpaudit` package runs a subprocess, `eval`, `exec`, `pickle`, `marshal`, `yaml.load` or `shelve`. Enforced by Bandit, Semgrep rules and an import/AST test. |
| NFR-SEC-02 | Pydantic models that may hold scanned data use `hide_input_in_errors=True`. Exceptions shown to users carry sanitised messages. |
| NFR-SEC-03 | Logging never includes evidence or scanned values. A redaction filter guards the log handler as a second layer. |
| NFR-SEC-04 | All regexes run on length-capped input and are covered by adversarial (ReDoS) timing tests. |
| NFR-DET-01 | Determinism: ordered iteration, sorted output, no randomness in rules, timestamps injectable. |
| NFR-PERF-01 | Static scan of a typical repository (< 500 candidate files) completes in under 10 s on a laptop. |
| NFR-MAINT-01 | Engine has no import dependency on API, UI, DB or AI packages (enforced by import-linter). |
| NFR-QA-01 | Ruff, MyPy (strict for `mcpaudit.core` and `mcpaudit.rules`), Bandit, pip-audit, Semgrep, pytest with branch coverage ≥ 85 % for engine and rules, all in CI. |
| NFR-PORT-01 | Linux and macOS supported. Windows paths recognised in scanned content. Windows as a host is best-effort. |
| NFR-DOC-01 | Documentation set per §11 of the brief. |

## 5. Definition of done (v0.1)

Taken from the brief and mapped to evidence:

| Criterion | Evidence |
|---|---|
| CLI works independently | CLI tests run with only base dependencies installed |
| Static scans work on real configs | Integration fixtures for each format in RESEARCH.md §6 |
| Rule tests | Per-rule positive/negative test matrix generated into DETECTION_RULES.md |
| Reproducible reports | FR-REP-03 test |
| Redaction | FR-REP-04 test |
| Malformed input does not crash | Fuzz-style tests (malformed JSON, deep nesting, huge numbers, invalid UTF-8, oversized) |
| Dashboard works | Frontend build plus API tests plus a Playwright smoke test |
| No Claude dependency | CI job without `ai` extra |
| No execution of scanned commands | NFR-SEC-01 test plus a test that patches `subprocess`/`os.exec*` to raise |
| CI passes | GitHub Actions green |
