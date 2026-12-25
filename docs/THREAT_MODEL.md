# MCPAudit — Threat Model

Status: Phase 1 baseline, verification column updated after Phase 3 (2026-12-24). Review whenever a trust boundary
changes (new input format, new network feature, multi-user support).

This document has two parts:

* **Part A** describes the threats MCPAudit **looks for** in MCP deployments,
  and which of them it cannot detect.
* **Part B** describes the threats **to MCPAudit itself**. The scanner reads
  hostile input by design, so it must not become an attack vector.

---

## Part A — Threats in the MCP ecosystem (detection coverage)

| # | Threat | Where it appears | Coverage | Rule family |
|---|---|---|---|---|
| A1 | Arbitrary command execution at server launch (shell wrappers, `curl \| sh`, inline interpreter code) | Client config | Static, high confidence | CFG |
| A2 | Excessive host privilege (sudo, privileged containers, host mounts, docker socket) | Client config | Static, high confidence | CFG |
| A3 | Over-broad filesystem scope (`/`, `~`, `~/.ssh`) | Client config args | Static, medium confidence (argument meaning is server-specific) | CFG |
| A4 | Plaintext credentials in configs, headers, URLs | Config, manifests | Static, high confidence for known formats; medium for generic | SEC, TRN |
| A5 | Loader hijacking via environment (`LD_PRELOAD`, `NODE_OPTIONS`) and disabled TLS verification | Config `env` | Static, high confidence | CFG |
| A6 | Tool poisoning / hidden instructions in descriptions | Tool, resource and prompt metadata | Heuristic **indicators** only | INJ |
| A7 | Cross-server tool shadowing and name collisions | Multiple servers in one client | Heuristic plus deterministic name collisions | TOOL, INJ |
| A8 | Rug pull (definitions change after approval) | Live or supplied metadata over time | Deterministic diff against a stored baseline. Needs ≥2 scans | TOOL-010 |
| A9 | Dangerous capability combinations ("lethal trifecta") | Tool metadata | Heuristic indicator | TOOL |
| A10 | Unpinned / auto-updating packages at launch | `npx -y`, `uvx`, `docker :latest` | Static, high confidence | DEP |
| A11 | Known-vulnerable dependency versions | Manifests, lockfiles, pinned launch args | Deterministic against OSV snapshot. Accuracy bounded by snapshot age | DEP |
| A12 | Typosquatted packages | Package names | Heuristic indicator | DEP |
| A13 | Plaintext HTTP, credentials in URL query, deprecated SSE | Remote server URLs | Static, high confidence | TRN |
| A14 | Local HTTP server exposed on all interfaces / DNS rebinding | Server launch args or env | Static, medium confidence | TRN |
| A15 | OAuth misconfiguration (no PKCE metadata, non-HTTPS issuer or redirect, wildcard redirects, deprecated grants) | OAuth config, AS/PRM metadata | Static on supplied metadata. Live on discovered metadata | AUTH |
| A16 | Unauthenticated remote server | Remote endpoint | Static: observation only (auth may be negotiated at runtime). Live: confirmed if listing succeeds without credentials | TRN-007 |
| A17 | Auto-approval of tool calls | Client settings (`alwaysAllow`, `autoApprove`) | Static, high confidence | CFG |

### Not covered (stated in every report's Limitations)

* Server **implementation** bugs (injection inside a tool handler, path
  traversal in server code, missing token-audience validation, token
  passthrough). These need code review or authorised dynamic testing.
* Behaviour that depends on runtime state, such as what a tool actually
  does when called, or responses that vary per user.
* Supply-chain compromise of a correctly pinned version not yet in OSV.
* Prompt injection carried in **tool results** at runtime. MCPAudit sees
  only metadata, never tool output.
* Semantic paraphrases of injection text that avoid every heuristic
  pattern. Indicators lower the risk of missing them but cannot remove it.

---

## Part B — Threats to MCPAudit

### B.1 Assets

| Asset | Why it matters |
|---|---|
| Secrets inside scanned files | Users point MCPAudit at configs that hold live credentials. |
| Host machine integrity | The CLI runs with the user's privileges. |
| Network position | Live mode runs inside the user's network and could reach internal services. |
| Scan results database | Shows where weaknesses are. Useful to an attacker. |
| AI API key and AI payloads | Third-party data transfer. |
| Report readers | HTML/Markdown reports are opened in browsers and renderers. |
| Integrity of results | False negatives give false assurance. |

### B.2 Trust boundaries

```
 ┌───────────── untrusted ─────────────┐        ┌── trusted (operator) ──┐
 │ scanned files / uploads             │        │ CLI flags, server env  │
 │ live MCP server responses           │  ───▶  │ mcpaudit config file   │
 │ OSV snapshot contents               │ engine │ baseline file*         │
 │ AI model responses                  │        └────────────────────────┘
 │ browser requests to local dashboard │
 └─────────────────────────────────────┘
 * a baseline file in a scanned repo is attacker-controllable; see T-15
```

### B.3 Adversaries

1. **Malicious config or metadata author:** commits a hostile `.mcp.json`
   or tool manifest to a repository that is later scanned in CI.
2. **Malicious MCP server:** answers live-mode discovery with hostile data.
3. **Malicious web page** in the operator's browser, targeting the local
   dashboard (CSRF, DNS rebinding).
4. **Network attacker** between MCPAudit and an MCP server or OSV.
5. **Third-party LLM provider** (honest but curious) receiving AI payloads.

### B.4 Threats and mitigations

Every mitigation names the test or control that verifies it. Test IDs are
created in Phase 2–8. Those still to be built are marked *(planned)*.

| ID | STRIDE | Threat | Mitigation | Verification |
|---|---|---|---|---|
| T-01 | E | **Command execution from scanned content.** A config's `command` is run by the scanner. | No subprocess, `os.system`, `os.exec*`, `eval`, `exec` anywhere in `mcpaudit`. Commands are parsed as data only, and shell tokenising uses `shlex.split(posix=True)` on strings, which never executes. | Bandit; ruff banned-API list; AST ban test (`tests/security/test_static_bans.py`); autouse fixture that makes `subprocess.Popen`, `os.exec*`, `os.spawn*`, `os.fork` raise in every test (`tests/conftest.py`). Semgrep project rules (`.semgrep.yml`), each proven to fire by `scripts/check_semgrep_probe.sh` (D-57) |
| T-02 | E/T | **Unsafe deserialisation.** | JSON via stdlib with `object_pairs_hook`, TOML via `tomllib`, JSONC via an in-house comment stripper feeding stdlib JSON. No YAML in v0.1 (later only `safe_load`). No pickle, no XML. | AST ban test (`tests/security/test_static_bans.py`); Semgrep `mcpaudit-no-unsafe-deserialisation` |
| T-03 | D | **Resource exhaustion:** huge files, many files, deep nesting, giant integers, symlink loops, `/dev/zero`, FIFOs. | FR-IN-05/06 limits. Size checked from `fstat` *and* enforced by a bounded read. `lstat` before open plus `O_NOFOLLOW`. Regular files only. Nesting checked before parsing. Python's int-string limit (4,300 digits) caught as a diagnostic. | `tests/unit/test_discovery.py`, `test_jsonparse.py`, `test_loaders.py` |
| T-04 | D | **ReDoS** in detection regexes. | No nested quantifiers. Input capped per line and field. Each pattern tested against adversarial strings with a time budget. Fallback to `google-re2` if a pattern cannot be made linear (D-09). | `tests/security/test_redos.py` (absolute budgets plus linear-growth checks; full rule set on adversarial metadata) |
| T-05 | T/E | **Path traversal / scope escape:** symlinks out of the root, `../` in upload names, report output paths. | Directory walk resolves every path and checks it stays under the root. Uploads stored under server-generated UUID names. The client filename is kept only as an escaped display label. CLI `--output` refuses to overwrite without `--force`. | Symlink-escape tests in `tests/unit/test_discovery.py`. Upload filename sanitising (`tests/api/test_api.py::test_upload_filenames_are_sanitised`) |
| T-06 | I | **Secret disclosure** through reports, terminal, logs, DB, exceptions, AI. | Redaction at detection time (raw values never leave the detector). A central `Redactor` re-sanitises every evidence string from every rule using all secret spans found in the document. Report serialisers run a final redaction pass. Pydantic `hide_input_in_errors`. Logging filter. DB stores redacted evidence only. | Engine canary tests (`tests/integration/test_engine.py`, `test_library.py::test_no_fake_secret_survives_full_ruleset`). CLI canaries across terminal, JSON, Markdown, HTML and the history DB (`tests/cli/test_cli.py`); API responses, report downloads and raw DB dump (`tests/api/test_api.py`); stored rows (`tests/persistence/test_store.py`); AI payloads (`tests/ai/test_ai.py`); log filter on every uvicorn handler, diagnostics, and fuzzed configs across all report formats (`tests/security/test_regression.py`, D-53–D-55) |
| T-07 | T | **Output injection:** ANSI/OSC escape sequences in the terminal, XSS in HTML reports, HTML/link injection in Markdown, Rich markup injection. | Terminal: strip C0/C1 controls (keep `\n`/`\t`), render scanned text as Rich `Text`, never markup. HTML: `html.escape` on every value (no template engine, D-33), no scripts, CSP `default-src 'none'; style-src 'unsafe-inline'; img-src 'none'`. Markdown: evidence in code fences longer than any backtick run inside, other text escaped. Dashboard: React escaping, no raw HTML. | `tests/cli/test_cli.py` (ESC/OSC sequences, Rich markup, `<script>`/`<img onerror>` in HTML, `javascript:` links in Markdown); `tests/api/test_api.py` (HTML download CSP); dashboard XSS rendering and link-scheme tests (`frontend/src/test/pages.test.tsx`), dashboard CSP and static-file confinement (`tests/api/test_dashboard_serving.py`) |
| T-08 | I/E | **SSRF from live mode:** internal hosts, cloud metadata, DNS rebinding, redirects, alternate IP encodings, proxy env vars. | FR-MODE-03 egress guard: resolve, validate every address, connect to the pinned IP with SNI/Host set, no redirects, `trust_env=False`, scheme allow-list `https` (http only with explicit flag). | Unit tests for address classes and encodings. Integration test with a local stub server reachable only through the override flag *(planned)* |
| T-09 | D/T | **Hostile server responses:** oversized bodies, endless SSE streams, endless pagination, server-initiated requests (sampling, roots, elicitation). | Byte caps, total deadline, page cap, cursor-repeat detection. The client advertises **no** client capabilities and answers any server-initiated request with a JSON-RPC error. Method allow-list enforced inside the client, not by callers. | Stub-server tests *(planned)* |
| T-10 | T | **Prompt injection into the AI explainer** (scanned text telling the model to downplay findings). | AI cannot change findings (FR-AI-03). Untrusted text delimited and labelled. No tools given to the model. Output shown as advisory text with a label. By default no evidence is sent. | `tests/ai/test_ai.py`: default payload has no scanned text; evidence opt-in sends only masked values; scanned text cannot close the data block; no tools; output escaped and swept; stored results byte-identical before and after explanations; AI disabled → 403 |
| T-11 | S/T | **Attacks on the local dashboard:** DNS rebinding, CSRF, LAN exposure. | Loopback bind by default. Host-header allow-list. Token required for non-loopback bind. State-changing endpoints require JSON body plus a custom header (blocks simple cross-site form posts). No CORS. `SameSite=Strict` session cookie if cookies are used. | `tests/api/test_api.py` (Host, Origin, CSRF, token, CORS absence) and a manual curl check |
| T-12 | T | **Tampered or stale vulnerability data.** | HTTPS download from the official OSV bucket. Zip read in memory with member-count and size caps; member names never used as paths. Snapshot timestamp recorded, staleness shown. Residual: no publisher signature. | `tests/unit/test_vulndb.py` (member names ignored, member-count and size caps); `db download` pinned host, no redirects, size/time caps (`tests/unit/test_download_and_reports.py`, D-32) |
| T-13 | R | **False assurance:** a clean report that hides skipped checks. | Check statuses, coverage section and limitations in every report. Exit code and summary show skipped/errored counts. | Published JSON schema requiring `checks`, `limitations` and `summary`; reports validated against it and drift-tested (`tests/security/test_regression.py`, D-56). SARIF notifications for skipped checks (`tests/unit/test_sarif.py`) |
| T-14 | I | **Retention of sensitive results.** | Redacted-only storage, retention purge, `DELETE /scans/{id}`. DB file created with mode 0600. | `tests/persistence/test_store.py` (0600 DB and WAL files, secure delete, retention), `tests/api/test_api.py` |
| T-15 | T | **Attacker-controlled suppression:** a malicious repo ships a baseline file that hides its own findings. | The baseline is never auto-loaded from the scanned tree. It must be passed with `--baseline`. Suppressions need a justification, and suppressed items are listed in reports. CI docs recommend keeping the baseline outside the scanned path or under CODEOWNERS. | `tests/security/test_regression.py::test_baseline_inside_scanned_tree_is_never_applied` |
| T-16 | T/E | **MCPAudit's own supply chain.** | Pinned, hash-locked dependencies. pip-audit and npm audit in CI. Dependabot. Minimal runtime dependencies for the engine. Actions pinned by commit SHA. Container runs as non-root and installs with `--require-hashes`. SBOM at release *(later)*. | CI jobs `python` (pip-audit), `dashboard` (npm audit), `semgrep`, `minimal-install`, `docker`; `.github/dependabot.yml` |
| T-17 | I | **Data leaks to third parties during scans** (package names to OSV, files to AI). | Static scans make **zero** network calls. Enforced by a test that installs a socket guard during the fixture suite. | Autouse fixture blocks `socket.connect`/`getaddrinfo` in every test (`tests/conftest.py`) |
| T-18 | E | **Advanced mode misuse** (active tests against unauthorised targets). | Disabled by default. Three-part gate (FR-MODE-05). No active tests shipped in v0.1. | Gate tests *(planned)* |

### B.5 Residual risks (accepted for v0.1)

* OSV data is not signed (T-12).
* Container base images are pinned by tag, not digest (D-58).
* Heuristic rules will miss paraphrased injection text (Part A "Not covered").
* A local user with access to the operator's account can read the SQLite DB.
  It holds redacted data only, but its findings show where weaknesses are.
* Single-user design: no RBAC. Running the dashboard for several users is
  unsupported until authentication and authorisation are designed (D-07).
