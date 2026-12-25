# MCPAudit — Engineering Decisions

Conservative decisions taken where the brief is ambiguous. Format:
decision, reason, consequence. Status is *accepted* unless marked.

**D-01 Python 3.12 baseline.** The brief says 3.12+. The development host
has only 3.10.12. `uv` (installed with `pip --user`, approved 2026-12-24)
provides a managed CPython 3.12.16 for the project. The system Python is
unchanged. CI runs 3.12 and 3.13.

**D-02 Input formats.** v0.1 supports JSON, JSONC and TOML. YAML is deferred
because no target client in RESEARCH §6 needs it. When added, it uses
`yaml.safe_load` only, behind the same limits.

**D-03 Live mode is HTTP-only.** The brief forbids executing scanned
commands, and introspecting a stdio server means launching it. So stdio
metadata is audited only from `tools/list`-style JSON the user exports
themselves. A sandboxed stdio launcher may later become an *advanced mode*
plug-in, never part of live mode.

**D-04 No archive uploads in the web UI (v0.1).** Archives bring zip bombs,
traversal and symlink entries. Users upload individual files or use the CLI
for directories.

**D-05 Server-side directory scans are opt-in.** The API scans directories
only under `MCPAUDIT_SCAN_ROOTS`, which the operator sets. Unset means the
"project directory" option in the UI shows the equivalent CLI command
instead.

**D-06 Offline vulnerability data.** OSV snapshot via explicit
`mcpaudit db update`. Scans never call OSV by default, so package names
are not sent to a third party. The live OSV API may become an opt-in flag
later.

**D-07 Single-operator dashboard.** No multi-user accounts or RBAC in v0.1.
Loopback bind by default. A token is mandatory for any other bind address.
Multi-user support needs its own threat-model revision.

**D-08 Stable finding IDs.** IDs are content-location fingerprints (never
secret values), so baselines and scan comparisons work across runs.
Reproducible reports use `SOURCE_DATE_EPOCH` plus `--scan-id`.

**D-09 Regex engine.** Stdlib `re`, with reviewed linear patterns, input
caps and ReDoS tests. Switch a pattern to `google-re2` only if it cannot be
made safe.

**D-10 Heuristic indicators are capped at High.** A heuristic match alone
never yields Critical. Confidence is reported separately from severity.

**D-11 Severity modifiers are absolute overrides, not arithmetic.** This
keeps the rationale readable: "default High; modifier docker-socket-mount →
Critical".

**D-12 Default CI failure threshold is `high`.** It can be changed with
`--fail-on`. Indicators count toward the threshold only at confidence ≥
medium, which avoids failing builds on weak heuristics.

**D-13 Documentation layout.** README, CONTRIBUTING, SECURITY and CHANGELOG
go at the repo root (GitHub conventions). Design documents go in `docs/`.

**D-14 SARIF output.** Not required by the brief. Listed as FR-REP-05 MAY
for v0.2. The JSON schema is designed so SARIF mapping is straightforward.

**D-15 Spec revision drift.** Rules cite the spec revision they were written
against. The live client supports both pre- and post-2026-07-28 discovery
(open item R-1).

**D-16 AI model.** The model ID is configurable. The default is chosen in
Phase 7 against the then-current model list, and no ID is hard-coded in
engine code.

**D-17 JSONC accepted everywhere.** Comments and trailing commas are accepted
in every `.json` file, not only VS Code ones. Over-accepting gives more
coverage. Strictly malformed JSON is still a diagnostic. Baseline files are
parsed strictly.

**D-18 In-house JSON parser.** Needed for line/column positions, duplicate-key
reporting and pre-allocation limits (see `ingest/jsonparse.py`). Scalars are
decoded by the stdlib on isolated tokens, and property tests compare results
with `json.loads`. Cost: pure-Python speed, about 2.6 s for a 5 MiB config.

**D-19 Expired suppressions are diagnostics.** Earlier designs reported them
as observations. Findings come only from rules, so an expired suppression
becomes a `baseline.expired` diagnostic and the finding is reported normally.

**D-20 Non-regular files are ignored during the walk.** FIFOs, sockets and
devices inside a scanned directory are never opened. Only an explicitly named
non-regular target gets a diagnostic. Opening re-checks with `fstat`, so a
swap between listing and opening is also refused.

**D-21 Engine and baseline live outside `core`.** `mcpaudit.engine` and
`mcpaudit.baseline` orchestrate ingestion, so they sit above it. The layer
order engine > baseline > ingest > core is enforced by import-linter.

**D-22 Fake credentials are built at test time.** Test secrets are assembled
from fragments by `tests/rules/helpers.py`, so no complete token-shaped string
is stored in the repository. This keeps GitHub push protection and other
secret scanners from blocking pushes or raising alerts.

**D-23 No checksum validation for GitHub tokens.** The CRC32 checksum format
could not be confirmed from an authoritative source, and wrong validation
would cause false negatives. Tokens are matched by prefix, charset and length,
plus an entropy and placeholder filter.

**D-24 Timing tests run without coverage.** ReDoS/timing tests carry the
`timing` marker. CI runs them in their own step without coverage tracing,
because tracing makes pure-Python code 5–10× slower and wall-clock budgets
meaningless.

**D-25 One rule catalogue, generated.** `docs/DETECTION_RULES.md` is generated
from rule metadata and test-case counts (`scripts/gen_rule_docs.py`). A test
fails when the file is stale.

**D-26 `.mcp.json` format label is `mcp_json`.** The file is shared by Claude
Code and VS Code Copilot, so it is no longer labelled `claude_code`. Cline
servers with a URL and no `type` are classified as SSE, following Cline's
documented default.

**D-27 P1 rules deferred.** Nine of the 17 P1 rules are listed as planned in
the catalogue. TOOL-010 (rug-pull diff) needs scan history (Phase 5), and
AUTH-004 needs live mode. The other seven are straightforward additions, not
blockers.

**D-28 CLI stack.** Typer + Rich, as the brief suggests. Typer's "pretty
exceptions" are disabled because they print local variables, which may hold
scanned secrets. Unexpected errors print only the exception type and exit 3.

**D-29 Exit codes.** 0 pass, 1 gate failed, 2 usage error, 3 could not complete,
130 interrupted. A missing target and an empty scan (nothing parsed) are 3, not
2: in CI an empty scan must not pass silently. `--allow-empty` opts out.

**D-30 Saved scans on by default.** `mcpaudit report <scan-id>` needs stored
results, so scans are saved as redacted JSON (0600, in a 0700 directory) under
the user data directory. `--no-save` disables this. This is the same content as
the JSON report, so nothing beyond what the user can already export is kept.
Superseded in Phase 5 by D-35.

**D-31 Snapshot date for imported OSV data.** By default it is the newest
`modified` timestamp among imported records, not the import time. Re-importing
an old export therefore cannot make the data look fresh.

**D-32 `db download` source and limits.** Only the export location documented
in the osv.dev repository (`docs/data.md`) is used:
`https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip`. The
host is pinned, redirects are refused, environment proxies are ignored unless
the operator opts in, a 2 GiB / 60 s limit applies, and the archive goes
through the same importer as `db import`. OSV publishes no checksum or
signature, so integrity rests on HTTPS (THREAT_MODEL T-12). The download module
is the only engine-side module allowed to use the network (AST ban test plus
import-linter exception).

**D-33 Report rendering without a template engine.** JSON, Markdown and HTML
are rendered with the stdlib (`json`, `html.escape`), so Jinja2 is not added as
a dependency. HTML reports have no scripts, inline CSS only, and a CSP of
`default-src 'none'`.

**D-34 Indicators in the terminal.** The findings table marks heuristic
indicators with `*` after the severity and observations with `(obs)`. A
separate Kind column would not fit an 80-column terminal.

**D-35 One history database for CLI and API.** Scan history lives in SQLite
(`<data home>/mcpaudit.db`) through SQLAlchemy 2.x, shared by the CLI and
`mcpaudit serve`. The per-scan JSON files from Phase 4 are gone; `report`
still accepts a JSON report path. SQLAlchemy is a core dependency (the CLI
needs it). FastAPI, uvicorn and python-multipart are an optional `server`
extra, so the CLI works without them.

**D-36 Storage details.** The file is created 0600 before SQLite opens it, and
SQLite gives the WAL and shared-memory files the same mode (tested).
`secure_delete` overwrites purged rows. WAL journaling with
`synchronous=NORMAL` was chosen because per-scan fsyncs cost seconds on slow
disks; the newest history write can be lost on power failure, but the
database is never corrupted. `MCPAUDIT_DB_SYNCHRONOUS` selects FULL, NORMAL or
OFF (the test suite uses OFF). Timestamps are ISO-8601 UTC strings. A
microsecond `saved_at` breaks ties between scans that finish in the same
second.

**D-37 Rug-pull detection reads history but the engine stays pure.** The engine
emits tool-definition hashes (`inventory.tool_fingerprints`). The caller (CLI
or API) looks up the previous scan of the same project and passes its hashes
in `ScanRequest.previous_tools`. Only hashes are stored, so MCP-TOOL-010 can
say *that* a definition changed, not *how*.

**D-38 API exposure.** Loopback only by default. A non-loopback bind requires a
24+ character bearer token, or the server refuses to start. Host allow-list,
CSRF custom header plus Origin check, no CORS. Swagger/ReDoc are disabled
because they load scripts from a CDN. TLS is the deployer's reverse proxy's
job and is documented.

**D-39 Uploads never touch disk.** Uploaded files are read into memory (≤ 20 ×
5 MiB, streamed body cap) and scanned with `Engine.scan_sources`. Names are
reduced to a sanitised base name, and directory structure is not preserved:
`--client-format` / `client_format` covers formats that depend on location.

**D-40 Overview statistics.** "Total findings" is reported twice, with explicit
labels: across all stored scans, and open in each project's latest scan.
Nothing is estimated or invented; an empty database returns zeros and empty
lists.

**D-41 Dashboard served by the API, same origin.** The production build is
written into `src/mcpaudit/api/webui/` (git-ignored, shipped in wheels via
hatch `artifacts`) and served by Starlette `StaticFiles`, which confines files
to the directory and does not follow symlinks. Same origin means no CORS, and
the existing CSRF header and Host checks cover the UI's requests. Hash routing
avoids server-side route fallbacks.

**D-42 Dashboard CSP.** `script-src 'self'; style-src 'self'` with no
`'unsafe-inline'`. Vite's module-preload polyfill and asset inlining are
disabled so the build contains no inline code or data-URL assets. Recharts
sets styles through the CSSOM, which CSP does not block.

**D-43 Token handling in the browser.** The token is requested only after a
401 and kept in `sessionStorage`, never `localStorage` or cookies (no ambient
credentials, nothing for CSRF to ride on). Downloads use `fetch` plus a blob
URL so the token is sent.

**D-44 No browser end-to-end tests in CI (for now).** Playwright would download
browser binaries in CI. Pages are covered by component tests against mocked API
responses, and the real integration was checked manually in a browser. Revisit
in Phase 8.

**D-45 Code splitting.** Only the Overview page uses charts, so it is
lazy-loaded. The initial bundle is about 307 kB (95 kB gzip); the chart chunk
is about 440 kB and loads on demand.

**D-46 Exact npm pins, no install scripts.** `package.json` pins exact
versions, `package-lock.json` is committed, and installs use
`npm ci --ignore-scripts`; the toolchain needs no install hooks. `npm audit`
runs in CI.

**D-47 AI is explanation-only and structurally isolated.** The model gets no
tools, and its text is stored in a separate table and shown as labelled
advisory text. Nothing parses the output into findings, severities or
settings. Reports stay deterministic and do not include AI text.

**D-48 Minimal AI payload by default.** Only MCPAudit's own rule metadata,
severities, kinds, confidence and counts are sent. Names, locations and
redacted evidence from scanned files need an explicit opt-in (CLI
`--include-evidence`, setting `ai_include_evidence`). Raw files are never
available to the AI module. `--dry-run` shows the exact request.

**D-49 Untrusted data fencing.** Scanned text goes inside a `<scan_data>` JSON
block with `<`, `>` and `&` escaped, under a system prompt that declares it
untrusted. This lowers the injection risk; D-47 is what makes injection
harmless.

**D-50 Model defaults.** `claude-opus-5-5` at effort `medium` (set explicitly;
it is that model's default), adaptive thinking left at the default, the
server-side refusal fallback on (`fallbacks: "default"`), non-streaming with
`max_tokens` 16,000. Model and effort are configurable; the model ID is
validated against `claude-…`.

**D-51 Credentials stay with the SDK.** The Anthropic SDK resolves credentials
(`ANTHROPIC_API_KEY`, `ant auth login` profiles, workload identity). MCPAudit
never reads them into its own state; the API reports only whether
`ANTHROPIC_API_KEY` is set.

**D-52 SARIF mapping.** Finding IDs go into `partialFingerprints`, baseline
suppressions become `suppressions` of kind `external`, and skipped or errored
checks become `toolExecutionNotifications`. `level` follows severity;
`security-severity` is 9.5/8.0/5.5/3.0/0.1.

## Phase 8: hardening and release

**D-53 Token patterns are prefix-anchored, not word-bounded.** Fuzzing found
that a leading `\b` lets a token through when it is glued to other text
(`prodghp_…`, or after an ANSI sequence such as `\x1b[31mghp_…`). The sweep
patterns now anchor on the vendor prefix alone. The one exception is the
generic `sk-` prefix, which keeps its word boundary because it would otherwise
match inside ordinary hyphenated words. A test keeps long hyphenated prose
readable.

**D-54 Diagnostics are sanitised like evidence.** Parser and adapter
diagnostics can quote keys and JSON pointers from the scanned file. The
engine now runs every diagnostic message and file label through the
document's `Redactor` and `safe_snippet` (control characters escaped, length
capped) and removes duplicates before they reach the result.

**D-55 Log redaction at the handler.** `mcpaudit serve` passes uvicorn a
logging config in which every handler has `RedactingFilter`. The filter
formats the record, sweeps known token shapes and escapes control characters,
including CR/LF, so query strings cannot leak tokens or forge log lines.
MCPAudit itself logs nothing from scanned files.

**D-56 Published JSON report schema.** `report.schema.json` (Draft 2020-12) is
generated from the Pydantic result model and shipped in the package. It
requires `checks`, `limitations` and `summary`, so a consumer can reject a
report that hides coverage information (T-13). A drift test and a CI step
keep it current.

**D-57 Semgrep with proven rules.** Project rules in `.semgrep.yml` duplicate
the AST ban test at a second layer and add frontend rules (no raw HTML, no
`localStorage` token, `noopener` on new-tab links). Semgrep's `paths.include`
entries are anchored globs that only match when Semgrep runs from the
repository root on `.`. With the earlier form the rules matched nothing and
the scan passed vacuously. `scripts/check_semgrep_probe.sh` therefore runs
the rules on a probe tree and fails unless every rule fires.

**D-58 Container image.** A three-stage build: Node builds the dashboard, uv
builds the wheel and exports the locked dependency set, and the runtime
installs both with `pip --require-hashes`. It runs as a non-root user (UID
10001) with `/data` as its volume and `serve --host 0.0.0.0` as the default
command. That bind needs `MCPAUDIT_API_TOKEN`, so the image fails closed
without one. The AI extra is opt-in (`--build-arg EXTRAS=server,ai`). Base
images are pinned by tag and Dependabot proposes updates. Digest pinning is
left to the deployer's mirror (recorded as a residual risk).

**D-59 CI actions pinned by commit SHA.** Every third-party action is pinned to
a full commit SHA, with the release tag in a comment. Dependabot covers uv,
npm, GitHub Actions and Docker.

**D-60 The token protects `/api/`, not the dashboard's static files.** The
container smoke test showed that with a token set, `/` returned 401, so the
dashboard could never load to ask for the token. Static files are public build
output with no scan data. Every path whose first segment is `api` needs the
token, matched case-insensitively and with leading slashes collapsed
(`needs_token`). `GET /api/v1/health` is the only exception.

**D-61 The log filter keeps the record's shape.** The first version replaced
`record.args` with `None`, which broke uvicorn's access formatter (it unpacks
the arguments) on every request. The filter now cleans the message and each
argument in place, leaves numbers as numbers, and sweeps formatted tracebacks.
A test drives uvicorn's real `AccessFormatter`.

## After Phase 8: first real-world run

**D-62 Hidden tool caches are not scanned.** Running MCPAudit on its own repository
produced seven MCP-SEC-005 indicators from `.import_linter_cache/`. Generated
caches never hold client configuration, so discovery now skips any hidden
directory ending in `_cache` or `-cache`, plus `.hypothesis`. Passing such a
directory as the scan root still scans it.

**D-63 Dotted identifiers are not generic secrets.** SEC-005 no longer reports
values made only of lowercase identifier segments joined by dots (module paths,
host names). Real tokens with dots, such as JWTs, are covered by their own
rules, and mixed-case dotted secrets are still reported. A positive case pins
that.

**D-64 Every directory MCPAudit creates is 0700.** `Path.mkdir(parents=True,
mode=0o700)` applies the mode only to the last component, so `db download`
left the data home 0775. `core.fsutil.make_private_dirs` creates each missing
component with 0700. MCPAudit's own data home (and directories inside it) is
also tightened to 0700 if an earlier version created it more open. Directories
outside it, or owned by another user, are never changed.

## Dashboard redesign

**D-65 Cross-assessment findings index endpoint.** `GET /api/v1/findings`
reads the existing `findings` index table, joined with its scan, so the
dashboard can list and filter results across assessments without loading
every stored result. By default it shows only each project's latest
assessment, using the same window function as the overview, so fixed issues
in old scans do not inflate the list. Filters are validated (closed sets,
category codes `[A-Za-z]{2,6}`) and the rows hold the same redacted metadata
the index already stores. No other API contract changed.

**D-66 Design system over per-page styling.** Colour, type scale and radii are
CSS variables (`index.css`) mapped into Tailwind's theme, and pages use the
shared components only. Severity always uses the same marker and colours.
Counts use Inter's tabular figures, not monospace: the system monospace's
dotted zero read as an 8 at small sizes in faint grey.

**D-67 Dependencies.** Added `lucide-react` (icons) and
`@fontsource-variable/inter` (the font, self-hosted so the CSP's
`font-src 'self'` holds), both pinned exactly to releases more than two weeks
old, with no install scripts. Removed `recharts`: the redesign shows
distributions with exact numbers and a proportional bar instead of
decorative charts. The bundle has no lazy chunk now; it is 380 kB
(115 kB gzipped).

**D-68 Scroll containers are positioned.** Tailwind's `sr-only` labels are
`position: absolute`. Inside an unpositioned `overflow: auto` box they
escaped the box and widened the page to 810 px on a 375 px phone. Table
scroll boxes and panels are `position: relative`.
