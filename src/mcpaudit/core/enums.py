"""Enumerations shared by the engine, reports and API."""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is more severe. Used for sorting and thresholds."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"high": 2, "medium": 1, "low": 0}[self.value]


class Kind(StrEnum):
    """Result classification (REQUIREMENTS.md section 2)."""

    FINDING = "finding"  # deterministic: condition confirmed in the artifact
    INDICATOR = "indicator"  # heuristic: requires manual validation
    OBSERVATION = "observation"  # informational


class CheckStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    NOT_APPLICABLE = "not_applicable"
    ERROR = "error"


class Transport(StrEnum):
    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable_http"
    SSE = "sse"
    UNKNOWN = "unknown"

    @property
    def is_http(self) -> bool:
        return self in (Transport.STREAMABLE_HTTP, Transport.SSE)


class Category(StrEnum):
    CONFIGURATION = "CFG"
    SECRETS = "SEC"
    TOOL_PERMISSIONS = "TOOL"
    PROMPT_INJECTION = "INJ"
    DEPENDENCIES = "DEP"
    TRANSPORT = "TRN"
    AUTHORIZATION = "AUTH"


class ArtifactKind(StrEnum):
    """Normalised artifact types that rules can target."""

    DOCUMENT = "document"  # every successfully parsed file (for secret scanning)
    CLIENT_CONFIG = "client_config"  # a file that defines MCP servers
    SERVER = "server"  # one MCP server definition
    TOOL_CATALOG = "tool_catalog"  # tools/resources/prompts metadata
    DEPENDENCY_MANIFEST = "dependency_manifest"
    OAUTH_METADATA = "oauth_metadata"
    ARTIFACT_SET = "artifact_set"  # cross-artifact rules receive the whole set


class ScanMode(StrEnum):
    STATIC = "static"
    LIVE = "live"
    ADVANCED = "advanced"


class AffectedType(StrEnum):
    SERVER = "server"
    TOOL = "tool"
    RESOURCE = "resource"
    PROMPT = "prompt"
    PACKAGE = "package"
    FILE = "file"
    OAUTH = "oauth"
    CLIENT = "client"
