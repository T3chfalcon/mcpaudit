"""Compact constructors and shared references for rule metadata."""

from __future__ import annotations

from collections.abc import Iterable

from mcpaudit.core.enums import ArtifactKind, Category, Confidence, Kind, Severity, Transport
from mcpaudit.core.rule import RuleMeta, SeverityModifier

SPEC = "https://modelcontextprotocol.io/specification/2026-07-28"
SPEC_SECURITY = f"{SPEC}/basic/security_best_practices"
SPEC_AUTH = f"{SPEC}/basic/authorization"
SPEC_AUTH_SECURITY = f"{SPEC}/basic/authorization/security-considerations"
SPEC_TRANSPORTS = f"{SPEC}/basic/transports"
SPEC_TOOLS = f"{SPEC}/server/tools"
SPEC_DEPRECATED = f"{SPEC}/deprecated"

HTTP = frozenset({Transport.STREAMABLE_HTTP, Transport.SSE})
STDIO = frozenset({Transport.STDIO})


def cwe(*ids: int) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (cwe ids, reference urls)."""
    return (
        tuple(f"CWE-{i}" for i in ids),
        tuple(f"https://cwe.mitre.org/data/definitions/{i}.html" for i in ids),
    )


def mod(mod_id: str, description: str, severity: Severity) -> SeverityModifier:
    return SeverityModifier(mod_id, description, severity)


def meta(
    rule_id: str,
    title: str,
    *,
    kind: Kind,
    severity: Severity,
    confidence: Confidence,
    applies_to: Iterable[ArtifactKind],
    description: str,
    detection_logic: str,
    limitations: str,
    impact: str,
    remediation: str,
    references: Iterable[str] = (),
    cwe_ids: Iterable[int] = (),
    transports: frozenset[Transport] | None = None,
    modifiers: Iterable[SeverityModifier] = (),
    version: int = 1,
) -> RuleMeta:
    ids, urls = cwe(*cwe_ids)
    return RuleMeta(
        id=rule_id,
        title=title,
        category=Category(rule_id.split("-")[1]),
        kind=kind,
        default_severity=severity,
        default_confidence=confidence,
        applies_to=frozenset(applies_to),
        description=" ".join(description.split()),
        detection_logic=" ".join(detection_logic.split()),
        limitations=" ".join(limitations.split()),
        impact=" ".join(impact.split()),
        remediation=" ".join(remediation.split()),
        references=(*references, *urls),
        cwe=ids,
        transports=transports,
        severity_modifiers=tuple(modifiers),
        version=version,
    )
