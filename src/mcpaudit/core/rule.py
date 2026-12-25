"""Rule contract (ARCHITECTURE.md section 5).

Rules are pure: they read an artifact plus read-only context and yield
RawResults. They must not do I/O, use the network, start processes, read
the clock or keep state between calls.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import ClassVar, Protocol

from mcpaudit.core.artifacts import Artifact, ArtifactSet
from mcpaudit.core.enums import (
    AffectedType,
    ArtifactKind,
    Category,
    Confidence,
    Kind,
    Severity,
    Transport,
)
from mcpaudit.core.limits import Limits
from mcpaudit.core.models import SourceLocation


@dataclass(frozen=True, slots=True)
class SeverityModifier:
    """A declared condition that sets an absolute severity (DECISIONS D-11)."""

    id: str
    description: str
    severity: Severity


@dataclass(frozen=True, slots=True)
class RuleMeta:
    id: str
    title: str
    category: Category
    kind: Kind
    default_severity: Severity
    default_confidence: Confidence
    applies_to: frozenset[ArtifactKind]
    description: str
    detection_logic: str
    limitations: str
    impact: str
    remediation: str
    references: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    transports: frozenset[Transport] | None = None  # None = any transport
    severity_modifiers: tuple[SeverityModifier, ...] = ()
    version: int = 1


@dataclass(frozen=True, slots=True)
class RawEvidence:
    """Evidence as produced by a rule. May contain secrets; never leaves the engine.

    `secrets` lists raw sensitive substrings the rule knows about. The engine
    masks them everywhere (in this and every other result) before building
    the public Evidence.
    """

    summary: str
    snippet: str | None = None
    matched_secret: str | None = None  # raw value; becomes a masked `matched`
    matched: str | None = None  # non-sensitive match text
    context: tuple[tuple[str, str], ...] = ()
    secrets: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RawResult:
    location: SourceLocation
    affected_type: AffectedType
    affected_name: str
    evidence: RawEvidence
    modifiers: tuple[str, ...] = ()
    confidence: Confidence | None = None
    discriminator: str = ""
    description: str | None = None  # optional instance-specific description


@dataclass(frozen=True, slots=True)
class Advisory:
    """A vulnerability record matched to an exact package version."""

    id: str
    summary: str
    severity: Severity | None  # deterministic mapping from CVSS / GHSA label, None if absent
    aliases: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()


class VulnDbReader(Protocol):  # implemented in mcpaudit.vulndb
    def is_available(self) -> bool: ...

    def snapshot_at(self) -> datetime | None: ...

    def source(self) -> str: ...

    def query(self, ecosystem: str, name: str, version: str) -> Sequence[Advisory]: ...


@dataclass(frozen=True, slots=True)
class RuleContext:
    limits: Limits
    artifact_set: ArtifactSet
    vulndb: VulnDbReader | None = None
    known_secrets: frozenset[str] = field(default_factory=frozenset)
    # Tool definition hashes from the previous scan of the same project, keyed by
    # fingerprint.tool_key(server, tool). None = no earlier scan to compare with.
    previous_tools: Mapping[str, str] | None = None
    previous_scan_id: str | None = None


class SkipCheck(Exception):
    """Raised by a rule when it cannot run for a documented reason."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Rule(ABC):
    meta: ClassVar[RuleMeta]

    @abstractmethod
    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        """Yield zero or more results for one artifact."""

    def applies(self, artifact: Artifact) -> bool:
        if artifact.artifact_kind not in self.meta.applies_to:
            return False
        transports = self.meta.transports
        if transports is None:
            return True
        transport = getattr(artifact, "transport", None)
        return transport is None or transport in transports
