"""What MCPAudit may send to an AI model (REQUIREMENTS FR-AI-02, THREAT_MODEL T-10).

Default payload: rule metadata (MCPAudit's own text), severity, kind, confidence
and the affected component *type*. Nothing taken from scanned files.

With include_evidence=True the operator additionally allows: affected component
name, location, and the already-redacted evidence (summary, matched text,
context, a capped snippet). Every string passes the redaction sweep again.
Raw files and unredacted values are never available to this module.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from mcpaudit.core.enums import CheckStatus
from mcpaudit.core.models import Finding, ScanResult
from mcpaudit.core.redaction import sweep
from mcpaudit.core.rule import RuleMeta
from mcpaudit.core.textsafe import truncate
from mcpaudit.reporting.common import SEVERITY_ORDER, grouped_checks

MAX_SNIPPET = 500
MAX_FINDINGS_IN_SUMMARY = 60


def _clean(text: str, limit: int = 2000) -> str:
    return truncate(sweep(text), limit)


def rule_payload(meta: RuleMeta | None) -> dict[str, Any] | None:
    if meta is None:
        return None
    return {
        "description": meta.description,
        "detection_logic": meta.detection_logic,
        "limitations": meta.limitations,
        "impact": meta.impact,
        "remediation": meta.remediation,
        "cwe": list(meta.cwe),
    }


def finding_payload(
    finding: Finding, meta: RuleMeta | None, include_evidence: bool
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "finding_id": finding.id,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "kind": finding.kind.value,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "severity_rationale": finding.severity_rationale,
        "affected_type": finding.affected.type.value,
        "suppressed": finding.suppressed is not None,
        "rule": rule_payload(meta),
    }
    if include_evidence:
        ev = finding.evidence
        loc = finding.location
        payload["untrusted_evidence"] = {
            "affected_name": _clean(finding.affected.name, 200),
            "location": _clean(f"{loc.file}:{loc.line or ''} {loc.pointer}".strip(), 500),
            "summary": _clean(ev.summary, 1000),
            "matched": _clean(ev.matched, 300) if ev.matched else None,
            "snippet": _clean(ev.snippet, MAX_SNIPPET) if ev.snippet else None,
            "context": {_clean(k, 100): _clean(v, 300) for k, v in sorted(ev.context.items())},
        }
    return payload


def summary_payload(
    result: ScanResult, metas: dict[str, RuleMeta], include_evidence: bool
) -> dict[str, Any]:
    active = [f for f in result.findings if f.suppressed is None]
    ranked = sorted(active, key=lambda f: (-f.severity.rank, f.rule_id, f.id))
    statuses = Counter(c.status.value for c in result.checks)
    return {
        "scan": {
            "scan_id": result.scan_id,
            "mode": result.mode.value,
            "rules_executed": len(result.rules_executed),
            "risk_rating": result.summary.risk_rating,
            "risk_score": result.summary.risk_score,
            "counts": {s.value: getattr(result.summary.counts, s.value) for s in SEVERITY_ORDER},
            "counts_by_kind": result.summary.counts_by_kind,
            "suppressed": result.summary.suppressed,
            "check_statuses": {s.value: statuses.get(s.value, 0) for s in CheckStatus},
            "checks_not_performed": [
                {
                    "rule_id": g.rule_id,
                    "status": g.status.value,
                    "reason": g.reason,
                    "targets": g.targets,
                }
                for g in grouped_checks(result, [CheckStatus.SKIPPED, CheckStatus.ERROR])
            ],
            "vulnerability_data_available": bool(result.vulndb and result.vulndb.available),
            "limitations": result.limitations,
        },
        "findings": [
            finding_payload(f, metas.get(f.rule_id), include_evidence)
            for f in ranked[:MAX_FINDINGS_IN_SUMMARY]
        ],
        "findings_not_included": max(0, len(ranked) - MAX_FINDINGS_IN_SUMMARY),
    }
