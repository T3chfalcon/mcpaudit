"""Public result model (ARCHITECTURE.md section 4).

Everything here is safe to serialise: evidence is already redacted and
escaped by the time these objects exist. Models hide input values in
validation errors so a bad value can never leak through an exception
message (THREAT_MODEL T-06).
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from mcpaudit.core.enums import (
    AffectedType,
    CheckStatus,
    Confidence,
    Kind,
    ScanMode,
    Severity,
    Transport,
)

REPORT_SCHEMA_VERSION = "1.0.0"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class SourceLocation(_Frozen):
    file: str = Field(description="Path relative to the scan root, or 'live:<host>/<method>'")
    pointer: str = Field(default="", description="RFC 6901 JSON Pointer into the document")
    line: int | None = None
    column: int | None = None


class AffectedComponent(_Frozen):
    type: AffectedType
    name: str


class Evidence(_Frozen):
    summary: str
    snippet: str | None = None
    matched: str | None = None
    context: dict[str, str] = Field(default_factory=dict)


class SuppressionInfo(_Frozen):
    justification: str
    expires: str | None = None


class Finding(_Frozen):
    id: str
    rule_id: str
    title: str
    description: str
    kind: Kind
    severity: Severity
    severity_rationale: list[str]
    confidence: Confidence
    evidence: Evidence
    location: SourceLocation
    affected: AffectedComponent
    impact: str
    remediation: str
    references: list[str]
    cwe: list[str]
    detected_at: datetime
    suppressed: SuppressionInfo | None = None


class CheckResult(_Frozen):
    rule_id: str
    target: str
    status: CheckStatus
    reason: str | None = None


class Diagnostic(_Frozen):
    """A problem with the input or the scan itself. Never echoes file content."""

    code: str
    file: str | None = None
    message: str


class SeverityCounts(_Frozen):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class RiskSummary(_Frozen):
    scoring_version: str
    counts: SeverityCounts
    counts_by_kind: dict[str, int]
    suppressed: int
    points: float
    risk_score: int
    risk_rating: str  # a Severity value or "none"


class VulnDbStatus(_Frozen):
    available: bool
    source: str | None = None
    snapshot_at: datetime | None = None
    stale: bool = False


class InventoryServer(_Frozen):
    name: str
    transport: Transport
    client_format: str
    location: SourceLocation


class ToolFingerprint(_Frozen):
    """Hash of a tool's model-visible definition (for change detection, MCP-TOOL-010)."""

    server: str
    tool: str
    sha256: str


class Inventory(_Frozen):
    """What was recognised, so a clean result still shows what was examined."""

    files_examined: int
    files_parsed: int
    servers: list[InventoryServer]
    tool_catalogs: int
    tools: int
    dependency_manifests: int
    oauth_documents: int
    unrecognised_files: list[str] = Field(default_factory=list)  # parsed, no MCP structure
    unrecognised_count: int = 0
    tool_fingerprints: list[ToolFingerprint] = Field(default_factory=list)


class ScanResult(_Frozen):
    schema_version: str = REPORT_SCHEMA_VERSION
    scan_id: str
    project_id: str
    started_at: datetime
    finished_at: datetime
    scanner_version: str
    ruleset_version: str
    mode: ScanMode
    rules_executed: list[str]
    checks: list[CheckResult]
    diagnostics: list[Diagnostic]
    findings: list[Finding]
    summary: RiskSummary
    inventory: Inventory
    vulndb: VulnDbStatus | None = None
    limitations: list[str]
    compared_with: str | None = None  # scan whose tool definitions were compared
