# MCPAudit CLI reference

`mcpaudit` is a static security scanner for MCP client configurations, tool
metadata and dependency manifests. It never runs, installs or contacts anything
named in the files it scans. The only network access in the whole tool is the
explicit `mcpaudit db download` command.

All example output below was produced by scanning the **synthetic fixtures** in
`tests/fixtures/library/` (`clean/` is a well-configured setup; `suspicious/` is
deliberately weak). No real configurations or credentials were used.

## Commands

| Command | Purpose |
|---|---|
| `mcpaudit scan <target>` | Scan a configuration file or a project directory |
| `mcpaudit report <scan-id \| report.json>` | Re-render a saved scan or a JSON report |
| `mcpaudit history list` | List saved scans (`report --list` is an alias) |
| `mcpaudit history compare <base> <head>` | New / resolved / unchanged findings between two scans (`--fail-on-new` for CI) |
| `mcpaudit history delete <id>` / `history purge` | Remove one scan / apply retention (deleted data is overwritten) |
| `mcpaudit serve` | Run the local HTTP API (needs the `server` extra, see [API.md](API.md)) |
| `mcpaudit explain <scan-id \| report.json>` | Optional AI explanation of a finding (`--finding`) or the scan; `--dry-run` shows the request and sends nothing ([AI.md](AI.md)) |
| `mcpaudit rules list` | List detection rules (`-c` to filter by category) |
| `mcpaudit rules show <rule-id>` | Detection logic, limitations, remediation, references |
| `mcpaudit db status` | Is vulnerability data installed, and how old is it? |
| `mcpaudit db import <archive>` | Import a local OSV export (zip, directory or JSON) |
| `mcpaudit db download` | Download OSV npm/PyPI exports over HTTPS and import them |
| `mcpaudit version` | Scanner, rule-set and report-schema versions |

`-h/--help` works on every command.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed; nothing at or above `--fail-on` |
| 1 | Scan completed; results at or above `--fail-on` were found |
| 2 | Usage error (bad option, unknown rule or category, unsupported mode) |
| 3 | Could not complete: target missing, **no supported file could be scanned**, unreadable or invalid input, output not writable, database error; with `--strict`, any check that could not be performed |
| 130 | Interrupted (Ctrl-C) |

Gate rules (`--fail-on`, default `high`): suppressed results and
observations never fail the gate. Heuristic indicators count only at medium or
high confidence (DECISIONS D-12). `--fail-on none` disables the gate.

An empty scan is never a pass: if no file could be parsed, the exit code is 3
unless you pass `--allow-empty`.

## `mcpaudit scan`

```
mcpaudit scan TARGET [options]
```

| Option | Description |
|---|---|
| `-f, --format text\|json\|markdown\|html\|sarif` | `text` (default) prints a terminal summary. Other formats print the report to stdout, or to `--output` |
| `-o, --output FILE` | Write the report to a file (created 0600). Refuses to overwrite without `--force` |
| `--fail-on SEVERITY\|none` | Gate threshold (default `high`) |
| `--strict` | Exit 3 if any check could not be performed |
| `-c, --category CFG\|SEC\|TOOL\|INJ\|DEP\|TRN\|AUTH` | Run only these categories (repeatable) |
| `-r, --rule ID` / `--exclude-rule ID` | Include or exclude rules (repeatable). Unknown IDs are errors, with a suggestion |
| `--client-format NAME` | Override structural detection of `mcpServers` maps: `claude_desktop`, `mcp_json`, `claude_code_user`, `cursor`, `windsurf`, `cline`, `copilot`, `vscode`, `vscode_settings`, `codex`, `generic` |
| `--exclude GLOB` | Skip relative paths matching the glob (repeatable) |
| `--baseline FILE` | Suppression baseline. Never loaded automatically from the scanned tree |
| `--db-dir DIR` | Vulnerability database location |
| `--scan-id ID`, `--project-id NAME` | Fixed identifiers. With `SOURCE_DATE_EPOCH`, JSON and Markdown output is byte-reproducible |
| `--save/--no-save` | Record the redacted result in the scan history (default: save). Needed for `report`, `history compare` and MCP-TOOL-010. With `--no-save` the history is still read (for MCP-TOOL-010) but not written |
| `--allow-empty` | Exit 0 when nothing scannable was found |
| `-v, --verbose` | Evidence, severity rationale, impact, remediation and references for each result |
| `-q, --quiet` | One summary line (for CI logs) |
| `--no-color` | Plain output (`NO_COLOR` is also honoured) |
| `--mode static` | The only mode available. Live and advanced modes are not implemented and are rejected |

### What the summary distinguishes

* **Findings table:** `HIGH` = deterministic finding; `HIGH*` = heuristic
  indicator (needs manual validation); `LOW (obs)` = informational observation;
  `(suppressed)` = matched a baseline entry.
* **Checks:** passed · with findings · **skipped** (with the reason) · **could
  not be performed** (rule error) · not applicable. Skipped checks are listed
  by name every time and are never counted as passed.
* **Input problems:** malformed, oversized or unsupported files (`parse.*`,
  `decode.*`, `limit.*`, `skip.*`).
* **Unrecognised:** files that parsed but contained no supported MCP structure.
* **Vulnerability data:** installed, stale, or **not installed, so MCP-DEP-001
  was SKIPPED, not passed**.

### Example: clean setup (synthetic fixture)

```text
$ mcpaudit scan tests/fixtures/library/clean
MCPAudit 0.1.0.dev0 · static scan of clean · scan demo-clean
Files: 7 examined, 7 parsed, 0 unrecognised · MCP servers: 7 · tools: 3 · manifests: 2 · rules: 53

Severity   Rule          Title                        Affected          Location
──────────────────────────────────────────────────────────────────────────────────────────
LOW        MCP-CFG-001   Shell interpreter launches   windows-wrapper   claude_desktop_config.json:14
                         an inline script
INFO       MCP-TRN-001   Remote MCP server over       local-dev         .vscode/mcp.json:10
                         plaintext HTTP
Checks: 221 passed · 2 with findings · 9 skipped · 0 could not be performed · 0 not applicable
  SKIPPED MCP-DEP-001: vulnerability database not installed (run `mcpaudit db import`) (9 target(s))
Vulnerability data: not installed: known-vulnerability checks (MCP-DEP-001) were SKIPPED, not passed
Risk: LOW  score 4/100  critical 0  high 0  medium 0  low 1  info 1
Gate: PASS nothing at or above high
Saved as scan demo-clean (mcpaudit report demo-clean)
$ echo $?
0
```

The Low result is the Windows `cmd /c npx …` wrapper, reported at Low by
design. The Info result is plaintext HTTP to `localhost`.

### Example: detailed output (synthetic fixture)

```text
$ mcpaudit scan tests/fixtures/library/suspicious --category CFG --verbose
...
1. CRITICAL Container runs with elevated privileges  MCP-CFG-004 · finding · confidence high · MCPA-221aae7cc6bb3364
   where: .mcp.json:5 /mcpServers/box/args/2  affected: server box
   evidence: container started with `--privileged`
   matched: --privileged
      docker run -i --privileged -v /var/run/docker.sock:/var/run/docker.sock tools/box:latest
   why this severity: default severity high (MCP-CFG-004); modifier 'privileged': --privileged disables nearly all isolation -> critical
   impact: Container escape or direct host access from a compromised server.
   fix: Remove --privileged and host namespace flags, drop capabilities (--cap-drop ALL), run as a non-root --user, and keep the default seccomp/AppArmor profiles.
```

### Example: CI usage

```bash
mcpaudit scan . --quiet --fail-on high --format json --output mcpaudit-report.json
```

```text
mcpaudit: gate FAIL; critical 2, high 13, medium 6, low 2, info 1; skipped checks 6; scan 7cd5e6f5-…
```

GitHub Actions step:

```yaml
- run: pipx install .   # MCPAudit is not published to PyPI yet; install from the checkout
- run: mcpaudit db status --require-fresh || mcpaudit db download
- run: mcpaudit scan . --fail-on high --format html --output mcpaudit.html --no-save
```

## `mcpaudit report`

```bash
mcpaudit history list
mcpaudit history compare scan-a scan-b --fail-on-new high
mcpaudit report demo-clean                       # Markdown to stdout
mcpaudit report demo-clean -f html -o clean.html
mcpaudit report path/to/report.json -f text -v   # re-render a JSON report
```

The argument is a saved scan ID or a path to a JSON report. JSON is validated
against the report schema before it is rendered.

## `mcpaudit rules`

```bash
mcpaudit rules list
mcpaudit rules list -c INJ -f json
mcpaudit rules list -f markdown          # same layout as docs/DETECTION_RULES.md, without test counts
mcpaudit rules show MCP-DEP-002
```

## `mcpaudit db`

```bash
mcpaudit db status [--require-fresh] [-f json]
mcpaudit db import ~/Downloads/npm-all.zip          # OSV export from https://osv.dev
mcpaudit db import ./osv-records/ -e pypi --snapshot-date 2026-12-01
mcpaudit db download [-e npm|pypi|all] [--keep-archive] [--use-proxy-env]
```

* The snapshot date defaults to the newest `modified` timestamp among the
  imported records, so the data never looks fresher than it is. It is reported
  as STALE after 7 days.
* `db download` fetches only
  `https://storage.googleapis.com/osv-vulnerabilities/{npm,PyPI}/all.zip`, the
  export location documented in the osv.dev repository (`docs/data.md`). The
  download uses certificate verification, refuses redirects, ignores proxy
  environment variables unless `--use-proxy-env` is given, has a 60-second
  timeout and a 2 GiB cap, and is written 0600 then imported by the same
  bomb-resistant importer as `db import`.
* **Integrity limitation:** OSV publishes no checksums or signatures for these
  archives, so integrity relies on HTTPS. This is stated whenever you run the
  command.
* OSV data comes from upstream databases under their own licences (mostly
  CC-BY 4.0). See the osv.dev documentation.

## Directories skipped when scanning

Version control (`.git`, `.hg`, `.svn`), dependency and build trees
(`node_modules`, `.venv`, `venv`, `site-packages`, `dist`, `build`, `.next`,
`coverage`, `htmlcov`), `__pycache__`, `.idea`, `.cache`, and hidden tool
caches: `.tox`, `.nox`, and any hidden directory whose name ends in `_cache` or
`-cache` (for example `.mypy_cache`, `.ruff_cache` or `.import_linter_cache`),
plus `.hypothesis`. To scan one of these, pass it as the scan target itself.
Use `--exclude` globs for anything else.

## Data locations

| Item | Default | Override |
|---|---|---|
| Data directory | `$XDG_DATA_HOME/mcpaudit` or `~/.local/share/mcpaudit` (Linux and macOS), 0700. Every directory MCPAudit creates is 0700, and an existing data directory with group or other access is tightened to 0700 | `MCPAUDIT_HOME` |
| Scan history | `<data>/mcpaudit.db` (SQLite, 0600, redacted results, `secure_delete`; shared with `mcpaudit serve`) | `MCPAUDIT_DB`, `--no-save` |
| Vulnerability DB | `<data>/osv/` (0700) | `--db-dir` |

## Security behaviour

* Scanned commands are parsed as text and never executed. The test suite blocks
  `subprocess`, `exec*`, `fork` and outbound sockets for every CLI test.
* Secrets are masked in every output: terminal, JSON, Markdown, HTML and saved
  results (for example `ghp_****(40 chars)`).
* Terminal control sequences in scanned text are shown as `\u{001B}` and
  never emitted. Rich markup in scanned text is printed literally.
* HTML reports contain no scripts and no external resources, and carry a
  restrictive Content-Security-Policy. Markdown reports escape scanned text,
  and evidence goes in code fences.
* Errors never print tracebacks or local variables (Typer's pretty exceptions
  are disabled). Unexpected failures print the exception type only.

## Scan history and rug-pull detection

Every saved scan records a SHA-256 hash of each tool's model-visible definition.
On the next scan of the same project (the target's directory name, or
`--project-id`), MCP-TOOL-010 compares the tools with the most recent earlier
scan. Changed definitions are Medium, and new tools on a known server are Low.
The first scan of a project reports the check as skipped. Retention defaults to
90 days and is applied after each saved scan (`mcpaudit history purge`).

## SARIF and GitHub code scanning

`--format sarif` writes SARIF 2.1.0. Each result keeps the MCPAudit finding ID
in `partialFingerprints` (so alerts stay stable across runs), suppressions
become SARIF suppressions, and skipped or failed checks become tool-execution
notifications, never passing results. Severities map to `level`
(critical/high → error, medium → warning, low/info → note) and to GitHub's
`security-severity`.

```yaml
- run: mcpaudit scan . --format sarif --output mcpaudit.sarif --fail-on none --no-save
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mcpaudit.sarif
```
