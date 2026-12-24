# MCPAudit — Architecture

Status: Phase 1 baseline, updated after Phase 2 (2026-12-24). This document fixes the **engine
interfaces** that the CLI, API, reports and dashboard build on. Changing a
contract in §4–§7 after Phase 2 needs an entry in DECISIONS.md.

## 1. Component overview

```
                ┌───────────────┐   ┌───────────────┐   ┌──────────────┐
                │ mcpaudit CLI  │   │ FastAPI app   │   │ React UI     │
                │ (typer+rich)  │   │ (+SQLAlchemy) │◀──│ (Vite, TS)   │
                └──────┬────────┘   └──────┬────────┘   └──────────────┘
                       │  ScanRequest      │  ScanRequest
                       ▼                   ▼
 ┌─────────────────────────────── mcpaudit (engine) ───────────────────────────┐
 │ ingest ──▶ parse ──▶ normalise ──▶ rule runner ──▶ redact ──▶ score ──▶ ScanResult │
 │   │          │          │              │                                     │
 │ discovery  loaders   adapters      rules/* (pure)        reporting/* (json, html, md)
 │ limits     jsonc     per-client    registry               ai/* (optional, post-hoc)
 │                                    vulndb (read-only snapshot)               │
 │ live/ (opt-in: egress guard + read-only MCP discovery client)                │
 │ advanced/ (gated framework, no active tests in v0.1)                         │
 └──────────────────────────────────────────────────────────────────────────────┘
```

Dependency direction (enforced by **import-linter** in CI):

```
cli ─┐
api ─┼──▶ reporting ──▶ core ◀── rules ◀── vulndb
ai ──┘                   ▲
live ────────────────────┘      (core imports nothing above it)
```

* `mcpaudit.core`, `mcpaudit.ingest` and `mcpaudit.rules` import no
  network library, no DB, no web framework and no AI SDK.
* `mcpaudit.live` is the only package allowed to import `httpx`.
* `mcpaudit.ai` is the only package allowed to import `anthropic`. It is an
  optional extra.

## 2. Repository layout (created in Phase 2)

```
MCPAudit/
├── pyproject.toml            # extras: [server], [ai], [dev]
├── uv.lock / requirements*.txt (hash-pinned)
├── src/mcpaudit/
│   ├── core/        models.py, enums.py, rule.py, registry.py, engine.py,
│   │                redaction.py, scoring.py, fingerprint.py, limits.py,
│   │                textsafe.py (control-char escaping), clock.py
│   ├── ingest/      discovery.py, loaders.py (json/jsonc/toml), detect.py,
│   │                adapters/{claude_desktop,claude_code,cursor,vscode,
│   │                windsurf,codex,cline,server_json,tools_list,npm,pypi}.py
│   ├── rules/       cfg/, sec/, tool/, inj/, dep/, trn/, auth/
│   ├── vulndb/      osv_store.py, versions.py (semver, PEP 440), update.py
│   ├── live/        egress.py, client.py, discovery.py
│   ├── advanced/    gate.py, plugin.py (interfaces only)
│   ├── reporting/   json_report.py, html_report.py, markdown_report.py,
│   │                schema/report.schema.json, templates/
│   ├── ai/          explain.py, payload.py
│   ├── cli/         main.py
│   └── api/         app.py, routes/, db/, security.py, settings.py
├── frontend/        Vite + React + TS + Tailwind + Recharts
├── tests/
│   ├── fixtures/    clean/, suspicious/, secrets/ (dummy canaries),
│   │                malformed/, oversized/ (generated at test time),
│   │                traversal/, tools/, deps/, osv_fixture/, auth/
│   ├── unit/ integration/ cli/ api/ security/ rules/
├── docs/            REQUIREMENTS, RESEARCH, ARCHITECTURE, THREAT_MODEL,
│                    DETECTION_RULES, DECISIONS, TESTING, INSTALLATION
├── README.md CONTRIBUTING.md SECURITY.md CHANGELOG.md
├── Dockerfile  .github/workflows/
```

## 3. Scan pipeline

1. **Request.** `ScanRequest(targets, mode, limits, rule_selection,
   baseline, clock, scan_id)`. Built by the CLI or API. The engine never
   reads CLI args or environment variables directly.
2. **Discovery** (`ingest.discovery`). Safe walk (FR-IN-05/06) yields
   `SourceFile(path_display, rel_path, size, bytes)`. Limit breaches become
   `Diagnostic`s.
3. **Parse** (`ingest.loaders`). Bytes → `ParsedDocument` (JSON value tree
   plus line/column index per JSON Pointer, duplicate-key list) or a
   parse diagnostic. JSONC: comments and trailing commas removed by a small
   tokenizer that keeps offsets, then stdlib `json`.
4. **Detect format** (`ingest.detect`). Structural fingerprints, one
   document → zero or more `ArtifactKind`s (for example `~/.claude.json`
   holds client config *and* per-project server maps).
5. **Normalise** (`ingest.adapters`). Each adapter emits typed artifacts:
   `ServerDefinition`, `ToolCatalog`, `DependencyManifest`, `OAuthConfig`,
   `AuthServerMetadata`, `ClientSettings`. Every field keeps its
   `SourceLocation`.
6. **Run rules.** For each artifact, run every enabled rule whose
   `applies_to` matches (kind, transport). Cross-artifact rules (duplicates,
   shadowing, capability combinations) get the whole `ArtifactSet`. A rule
   that raises is caught: its check becomes `error` with the exception
   *type* only, and other rules continue.
7. **Redact.** `Redactor` collects every secret span found by SEC rules plus
   all literal env/header values classified as sensitive, then sanitises
   every `Evidence` from every rule before any `Finding` is built.
8. **Score.** Severity modifiers already applied by the rule. The scorer
   computes the scan risk summary (§7).
9. **Baseline.** Mark suppressed findings. Report expired suppressions as
   observations.
10. **Result.** Immutable `ScanResult`, consumed by reporters, CLI, API.

Static mode never opens a socket (test-enforced). Live mode adds a step
between 1 and 3: `live.discovery` fetches metadata into in-memory
`SourceFile`s labelled `origin=live:<host>`, which then go through the same
parse/normalise/rule path.

## 4. Core data model (contract)

Pydantic v2 models, all `frozen=True`, `extra="forbid"`,
`hide_input_in_errors=True`. Sketch, field names are binding:

```python
class Severity(StrEnum):   CRITICAL="critical"; HIGH="high"; MEDIUM="medium"; LOW="low"; INFO="info"
class Confidence(StrEnum): HIGH="high"; MEDIUM="medium"; LOW="low"
class Kind(StrEnum):       FINDING="finding"; INDICATOR="indicator"; OBSERVATION="observation"
class CheckStatus(StrEnum):PASSED="passed"; FAILED="failed"; SKIPPED="skipped"; NOT_APPLICABLE="not_applicable"; ERROR="error"
class Transport(StrEnum):  STDIO="stdio"; STREAMABLE_HTTP="streamable_http"; SSE="sse"; UNKNOWN="unknown"

class SourceLocation(BaseModel):
    file: str                    # path relative to scan root, or "live:<host>/<method>"
    pointer: str                 # RFC 6901 JSON Pointer, "" for whole file
    line: int | None; column: int | None

class Evidence(BaseModel):
    summary: str                 # human sentence, no raw secret
    snippet: str | None          # REDACTED, length-capped (≤ 300 chars), control chars escaped
    matched: str | None          # redacted match, e.g. "ghp_****…(40 chars)"
    context: dict[str, str]      # small, redacted key/values (e.g. {"transport":"stdio"})

class Finding(BaseModel):
    id: str                      # "MCPA-" + 16 hex of fingerprint (§6)
    rule_id: str; title: str; description: str
    kind: Kind; severity: Severity; severity_rationale: list[str]
    confidence: Confidence
    evidence: Evidence; location: SourceLocation
    affected: AffectedComponent  # {type: server|tool|resource|prompt|package|file|oauth, name}
    impact: str; remediation: str; references: list[str]; cwe: list[str]
    detected_at: datetime
    suppressed: SuppressionInfo | None = None

class CheckResult(BaseModel):
    rule_id: str; target: str; status: CheckStatus; reason: str | None

class Diagnostic(BaseModel):
    code: str                    # e.g. "parse.invalid_json", "limit.file_size"
    file: str | None; message: str   # sanitised, never echoes content

class ScanResult(BaseModel):
    schema_version: str          # report schema, semver
    scan_id: str; project_id: str
    started_at: datetime; finished_at: datetime
    scanner_version: str; ruleset_version: str; scoring_version: str
    mode: ScanMode
    rules_executed: list[str]
    checks: list[CheckResult]; diagnostics: list[Diagnostic]
    findings: list[Finding]      # sorted (severity desc, rule_id, location)
    summary: RiskSummary
    vulndb: VulnDbStatus | None  # snapshot time, stale flag, or "unavailable"
    limitations: list[str]
```

`project_id` = basename of the scan root, or `--project-id`. It never
contains an absolute path (paths can carry user names).

## 5. Rule interface (contract)

```python
@dataclass(frozen=True)
class RuleMeta:
    id: str                      # "MCP-CFG-001"
    title: str; category: Category; kind: Kind
    default_severity: Severity; default_confidence: Confidence
    applies_to: frozenset[ArtifactKind]
    transports: frozenset[Transport] | None   # None = any
    description: str; detection_logic: str; limitations: str
    impact: str; remediation: str
    references: tuple[str, ...]; cwe: tuple[str, ...]
    severity_modifiers: tuple[SeverityModifier, ...]   # declared, documented
    version: int                 # bump when logic changes

@dataclass(frozen=True)
class SeverityModifier:
    id: str                      # "docker-socket-mount"
    description: str
    severity: Severity           # absolute override, not +/- arithmetic

class RuleContext(Protocol):     # read-only
    limits: Limits
    vulndb: VulnDbReader | None
    artifact_set: ArtifactSet    # for cross-artifact rules

class Rule(ABC):
    meta: ClassVar[RuleMeta]
    @abstractmethod
    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]: ...

@dataclass(frozen=True)
class RawResult:
    location: SourceLocation; affected: AffectedComponent
    evidence: RawEvidence        # may hold secret spans; never leaves the engine
    modifiers: tuple[str, ...]   # ids from meta.severity_modifiers that fired
    confidence: Confidence | None = None   # override within rule's declared range
    discriminator: str = ""      # extra stable key for fingerprinting (§6)
```

Severity resolution is deterministic: if any modifier fired, the highest
severity among fired modifiers wins, otherwise `default_severity`. Indicators
are then capped at High (D-10). The rationale lists the default plus each
fired modifier.

Rules are registered with a decorator. Registry load fails at import time
if an ID is duplicated or metadata is incomplete (empty limitations or
remediation fails the build).

## 6. Identity, determinism and reproducibility

* **Finding fingerprint** = SHA-256 over
  `rule_id \0 location.file \0 location.pointer \0 affected.type \0 affected.name \0 discriminator`.
  It never includes a secret value. Stable across runs and machines, so it
  is used for suppression baselines and scan comparison.
* **Scan ID** = UUIDv4, or `--scan-id` for reproducible output.
* **Clock** is injected. `SOURCE_DATE_EPOCH` fixes all timestamps.
* All iteration sorted (files by relative path, keys by insertion order of
  the parsed document, findings by `(severity rank, rule_id, file, pointer,
  id)`).
* JSON reports serialised with sorted keys and `ensure_ascii=False`.

## 7. Scoring (version `score-v1`)

Transparent and deterministic. No AI.

```
weight(severity)     = {critical: 10, high: 6, medium: 3, low: 1, info: 0}
factor(kind, conf)   = finding → 1.0
                       indicator → {high: 0.7, medium: 0.4, low: 0.2}
                       observation → 0
points               = Σ weight × factor   over unsuppressed results
risk_score (0–100)   = round(100 × (1 − e^(−points / 25)))
risk_rating          = highest severity among unsuppressed results with
                       kind=finding, or kind=indicator with confidence ≥ medium;
                       "none" if empty
```

Reports show the per-severity counts, `points`, `risk_score` and
`risk_rating`, together with the formula version. The exponential curve
keeps the score between 0 and 100 without hiding counts: one critical
finding scores 33, three high findings score 51.

## 8. Redaction

* `Secret` spans: `(start, end, kind)` against the original text.
  Replacement: up to the first 4 characters **only** for known public
  prefixes (`ghp_`, `sk-ant-`, `AKIA`, `xoxb-`, …), then `****`, then
  `(N chars)`. Generic secrets show no characters.
* Applied in 3 layers: (1) rules build `RawEvidence` with spans;
  (2) `Redactor` masks all known spans of the document in every evidence
  string, plus a pattern sweep for known token formats; (3) reporters and
  the API serialiser run the pattern sweep again.
* Logging: a `logging.Filter` runs the pattern sweep on every record. No
  code logs evidence at INFO or above.

## 9. Live metadata client (`mcpaudit.live`)

* `egress.resolve_and_check(url) -> PinnedTarget`: scheme allow-list,
  IDNA normalisation, `ipaddress` classification of **every** A/AAAA
  answer, rejection list (loopback, private, link-local, CGNAT
  100.64/10, multicast, reserved, unspecified, ULA fc00::/7,
  IPv4-mapped/6to4/Teredo embedding a blocked v4, 169.254.169.254,
  fd00:ec2::254). Literal-IP URLs parsed with `ipaddress` after rejecting
  non-canonical forms.
* `httpx.Client(transport=PinnedTransport, trust_env=False,
  follow_redirects=False, timeout=…)` with byte-capped streaming reads.
* JSON-RPC method **allow-list** inside the client. Handshake and discovery
  per protocol revision (open item R-1).
* Results become `SourceFile`s and go through the normal pipeline. Live-only
  rules (for example `MCP-TRN-007` confirmed) read `LiveObservation`
  artifacts (HTTP status, headers subset, auth challenge).

## 10. Advanced mode (`mcpaudit.advanced`)

Interfaces only in v0.1:

```python
class ActiveTest(ABC):
    meta: ActiveTestMeta     # id, description, risk, required_isolation
    def run(self, target: AuthorisedTarget, sandbox: Sandbox) -> Iterable[RawResult]: ...
```

`gate.authorise()` requires: `advanced.enabled=true` in config,
`--i-am-authorised-to-test <target>` matching the target exactly, and a
`Sandbox` whose `verify()` passes (for example a Docker network with no
egress). The registry ships empty.

## 11. Persistence (API only)

SQLite through SQLAlchemy 2.x ORM. Tables:

| Table | Key columns |
|---|---|
| `scans` | id, project_id, mode, status, started_at, finished_at, scanner_version, ruleset_version, scoring_version, risk_score, risk_rating, counts_json, vulndb_json, limitations_json |
| `findings` | pk, scan_id FK, finding_id (fingerprint), rule_id, kind, severity, confidence, title, evidence_json (redacted), location_json, affected_type, affected_name, suppressed |
| `checks` | scan_id FK, rule_id, target, status, reason |
| `diagnostics` | scan_id FK, code, file, message |
| `tool_snapshots` | scan_id FK, server_key, tool_name, definition_hash — for rug-pull diffing (TOOL-010) |
| `settings` | key, value_json |

Comparison of scans = set difference on `finding_id`: new, resolved, unchanged.

## 12. API surface (Phase 5)

```
POST   /api/v1/scans                 multipart upload (≤20 files) or {"root": "<allowed-root-relative path>"}
GET    /api/v1/scans                 ?page, ?project_id
GET    /api/v1/scans/{id}
DELETE /api/v1/scans/{id}
GET    /api/v1/scans/{id}/findings   ?severity, ?kind, ?rule_id
GET    /api/v1/findings/{scan_id}/{finding_id}
GET    /api/v1/scans/{id}/report.{json|html|md}
GET    /api/v1/compare?base={id}&head={id}
GET    /api/v1/rules  /api/v1/rules/{rule_id}
GET    /api/v1/stats/overview        totals, severity breakdown, trend (from DB only)
GET/PUT /api/v1/settings
POST   /api/v1/scans/{id}/explain    (only when the ai extra is configured)
```

Scans run in a worker thread pool with a bounded queue (max 2 concurrent)
so a large upload cannot block the event loop.

## 13. Technology choices

Versions are pinned through a lock file in Phase 2, picking the newest
stable releases available then. Version numbers are not guessed here.

| Concern | Choice | Reason |
|---|---|---|
| Models | Pydantic v2 | Validation, JSON Schema export for the report schema |
| CLI | Typer + Rich | Typed CLI, help generation, safe `Text` rendering |
| HTTP (live) | httpx | Custom transports for IP pinning, strict timeouts |
| API | FastAPI + Uvicorn | Required stack |
| DB | SQLAlchemy 2.x + SQLite | Required stack, parameterised by construction |
| Templates | Jinja2 (autoescape on) | HTML reports |
| Versions | `packaging` (PEP 440) + small in-house npm semver range matcher with tests | No heavy deps in engine |
| Tooling | uv (env + lock), Ruff, MyPy, Bandit, pip-audit, Semgrep, import-linter, pytest, pytest-cov, hypothesis (fuzzing parsers) |
| Frontend | React + TS + Vite + Tailwind + Recharts, Vitest, Playwright smoke |
| AI | `anthropic` SDK, optional extra, model configurable |

## 14. Phase 2 as-built notes

Differences from the plan above, all recorded in DECISIONS.md:

* `src/mcpaudit/engine.py` and `src/mcpaudit/baseline.py` sit at package top
  level (D-21). `core/artifacts.py` holds the normalised artifact types.
* Client formats share one adapter (`ingest/adapters/mcp_config.py`), which
  detects the format by structure. Other adapters: `tool_catalog.py`,
  `dependencies.py` (package.json, package-lock v1–v3, requirements, pyproject,
  server.json packages) and `metadata.py` (OAuth metadata, server.json remotes).
* `ScanResult.inventory` lists every recognised server, catalog and manifest,
  so a clean scan still shows what was examined.
* Expired suppressions produce a `baseline.expired` diagnostic (D-19).
* Live and advanced modes raise `UnsupportedModeError` until they are built.
