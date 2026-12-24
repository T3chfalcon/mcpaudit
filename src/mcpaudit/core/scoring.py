"""Deterministic severity resolution and scan risk scoring (ARCHITECTURE.md section 7).

No AI, no randomness. Changing any constant here requires bumping
SCORING_VERSION and documenting the change.
"""

from __future__ import annotations

import math
from collections.abc import Iterable

from mcpaudit.core.enums import Confidence, Kind, Severity
from mcpaudit.core.models import Finding, RiskSummary, SeverityCounts
from mcpaudit.core.rule import RuleMeta

SCORING_VERSION = "score-v1"

SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 6.0,
    Severity.MEDIUM: 3.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}
INDICATOR_FACTOR: dict[Confidence, float] = {
    Confidence.HIGH: 0.7,
    Confidence.MEDIUM: 0.4,
    Confidence.LOW: 0.2,
}
SCALE = 25.0
INDICATOR_CAP = Severity.HIGH  # DECISIONS D-10


class UnknownModifierError(ValueError):
    pass


def resolve_severity(meta: RuleMeta, fired: Iterable[str]) -> tuple[Severity, list[str]]:
    """Return (severity, rationale) from rule defaults and fired modifier ids."""
    declared = {m.id: m for m in meta.severity_modifiers}
    fired_ids = sorted(set(fired))
    rationale = [f"default severity {meta.default_severity.value} ({meta.id})"]
    severity = meta.default_severity
    fired_mods = []
    for mod_id in fired_ids:
        mod = declared.get(mod_id)
        if mod is None:
            raise UnknownModifierError(f"{meta.id}: undeclared severity modifier {mod_id!r}")
        fired_mods.append(mod)
        rationale.append(f"modifier '{mod.id}': {mod.description} -> {mod.severity.value}")
    if fired_mods:
        severity = max((m.severity for m in fired_mods), key=lambda s: s.rank)
    if meta.kind is Kind.INDICATOR and severity.rank > INDICATOR_CAP.rank:
        severity = INDICATOR_CAP
        rationale.append("heuristic indicator capped at high (D-10)")
    return severity, rationale


def finding_points(severity: Severity, kind: Kind, confidence: Confidence) -> float:
    if kind is Kind.OBSERVATION:
        return 0.0
    factor = 1.0 if kind is Kind.FINDING else INDICATOR_FACTOR[confidence]
    return SEVERITY_WEIGHT[severity] * factor


def counts_toward_rating(kind: Kind, confidence: Confidence) -> bool:
    if kind is Kind.FINDING:
        return True
    return kind is Kind.INDICATOR and confidence.rank >= Confidence.MEDIUM.rank


def summarise(findings: Iterable[Finding]) -> RiskSummary:
    counts = dict.fromkeys(Severity, 0)
    by_kind = dict.fromkeys((k.value for k in Kind), 0)
    suppressed = 0
    points = 0.0
    rating: Severity | None = None
    for f in findings:
        if f.suppressed is not None:
            suppressed += 1
            continue
        counts[f.severity] += 1
        by_kind[f.kind.value] += 1
        points += finding_points(f.severity, f.kind, f.confidence)
        if counts_toward_rating(f.kind, f.confidence) and (
            rating is None or f.severity.rank > rating.rank
        ):
            rating = f.severity
    points = round(points, 4)
    score = round(100 * (1 - math.exp(-points / SCALE)))
    return RiskSummary(
        scoring_version=SCORING_VERSION,
        counts=SeverityCounts(**{s.value: n for s, n in counts.items()}),
        counts_by_kind=by_kind,
        suppressed=suppressed,
        points=points,
        risk_score=score,
        risk_rating=rating.value if rating is not None else "none",
    )
