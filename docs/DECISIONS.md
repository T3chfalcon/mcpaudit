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
The database-backed history arrives with the API in Phase 5.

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
