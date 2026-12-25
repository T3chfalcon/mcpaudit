# Testing

All tests run offline. No test touches real credentials, production systems
or third-party infrastructure. Every secret in the fixtures is synthetic.

## Running the suites

```bash
uv sync --locked
uv run pytest -m "not timing" --cov --cov-fail-under=85   # main suite with coverage
uv run pytest -m timing                                    # ReDoS / performance budgets
(cd frontend && npm ci --ignore-scripts && npm run typecheck && npm test)
```

Run the timing suite without coverage. Coverage tracing slows the regex
engine enough to break absolute time budgets (DECISIONS D-24).

On slow disks, `MCPAUDIT_DB_SYNCHRONOUS=OFF` (set automatically by
`tests/conftest.py`) skips SQLite fsyncs in tests. Never set it in production.

## Static and supply-chain checks

```bash
uv run ruff check src tests scripts && uv run ruff format --check src tests scripts
uv run mypy                                   # strict
uv run bandit -q -c pyproject.toml -r src
uv run lint-imports                           # layering and forbidden-import contracts
uvx semgrep scan --config .semgrep.yml --error --metrics=off .   # from the repository root
SEMGREP="uvx semgrep" scripts/check_semgrep_probe.sh             # proves every Semgrep rule fires
uv export --format requirements-txt --no-emit-project --all-extras -q > /tmp/req.txt && uv run pip-audit -r /tmp/req.txt --disable-pip
(cd frontend && npm audit --audit-level=high)
```

Generated files must stay current. CI regenerates them and fails on a diff:

```bash
uv run python scripts/gen_rule_docs.py        # docs/DETECTION_RULES.md
uv run python scripts/gen_report_schema.py    # src/mcpaudit/reporting/schema/report.schema.json
```

## Layout

| Directory | What it covers |
|---|---|
| `tests/unit/` | Discovery limits, JSON/JSONC/TOML parsing, loaders, normalisation, redaction, scoring, fingerprints, CVSS, OSV store, reporters, SARIF, download hardening |
| `tests/rules/` | Positive and negative case tables for every rule (`cases_*.py`); `test_catalogue.py` keeps `DETECTION_RULES.md` in sync |
| `tests/integration/` | Full engine runs on the fixture library, including the "no fake secret survives the full rule set" canary |
| `tests/cli/` | Every command, exit codes, output escaping, redaction canaries across all report formats and the history database |
| `tests/persistence/` | SQLite store: permissions (0600 DB and WAL), secure delete, retention, ordering, schema version |
| `tests/api/` | Host allow-list, Origin/CSRF, bearer token, CORS absence, upload limits and filename handling, report downloads, dashboard serving and CSP |
| `tests/ai/` | Payload minimisation, untrusted-data fencing, output escaping, refusal handling, against a fake client (no live API calls) |
| `tests/security/` | AST ban on process execution, eval and unsafe deserialisation; ReDoS budgets; fuzzing and security regressions; CLI without optional extras |
| `frontend/src/test/` | Dashboard API client and pages (Vitest + Testing Library, mocked API), including XSS rendering and link schemes |

## Security test guarantees

`tests/conftest.py` installs autouse guards for every test. Process creation
(`subprocess.Popen`, `os.exec*`, `os.spawn*`, `os.fork`, `os.system`) raises,
and so does any network connection (`socket.connect`, `getaddrinfo`). A test
that would make MCPAudit execute or contact anything fails, even if the code
path is new.

`tests/security/test_regression.py` adds:

* **Fuzzing (Hypothesis).** Generated MCP configs and tool catalogs full of
  escape sequences, bidi controls, markup, path traversal and a canary token
  run through every rule and every report format. No rule may crash, the
  canary must not appear in any output, and no control character may reach a
  finding. Arbitrary bytes under each supported file name must produce
  diagnostics, not crashes.
* **Log redaction.** The uvicorn logging config used by `mcpaudit serve` puts
  the redacting filter on every handler. Secrets are masked and CR/LF cannot
  forge log lines.
* **Baseline injection (T-15).** A baseline file planted inside the scanned
  tree is never applied.
* **Report schema (T-13).** JSON reports validate against the published
  schema, and the schema rejects reports without check statuses, limitations
  or a summary.

`tests/security/test_minimal_install.py` blocks the server and AI packages and
runs the CLI as it would run after a plain `pip install .`. The CI
`minimal-install` job checks the same thing on a real minimal install.

## Fixtures

`tests/fixtures/` holds clearly synthetic inputs. That covers client configs
for every supported format, tool catalogs, dependency manifests, OAuth
metadata, registry `server.json` files, malformed inputs, a clean and a
suspicious project corpus (`library/`), and synthetic OSV advisories
(`MCPA-TEST-0001`–`0004`). Tokens are generated with valid shapes (for
example `tests/rules/helpers.py:gh_token`), so the detectors fire, but they
are not real credentials.

## Adding a rule

1. Implement it in `src/mcpaudit/rules/<category>.py` with its metadata.
2. Add at least one positive and one negative case to the matching
   `tests/rules/cases_*.py` table. The catalogue test fails if a rule has
   neither.
3. Run `uv run python scripts/gen_rule_docs.py` and commit the regenerated
   `docs/DETECTION_RULES.md`.
4. If the rule has regexes, add them to the ReDoS budget test.

## Not covered by automated tests

* No browser end-to-end test runs in CI. The dashboard is covered by
  component tests with a mocked API plus manual browser checks (PROGRESS.md).
* `db download` runs against a simulated server only.
* AI explanations are tested against a fake client only.
* Cursor, Windsurf, Codex CLI, Claude Desktop and registry `server.json`
  formats are tested against fixtures built from documentation research, not
  verified against current vendor documentation (RESEARCH.md §6).
