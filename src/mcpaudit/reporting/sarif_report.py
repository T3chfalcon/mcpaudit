"""SARIF 2.1.0 output (for GitHub code scanning and other SARIF consumers).

Mapping:
  rule            -> tool.driver.rules[] (description, remediation as help, tags, security-severity)
  finding         -> results[] with ruleId, level, message, location, partialFingerprints
  suppressed      -> results[].suppressions (kind "external", with the justification)
  skipped/errored -> invocations[].toolExecutionNotifications (never presented as passing)
Deterministic: rules and results are sorted, no timestamps beyond the scan's own.
"""

from __future__ import annotations

import json
from typing import Any

from mcpaudit.core.enums import CheckStatus, Severity
from mcpaudit.core.models import Finding, ScanResult
from mcpaudit.reporting.common import grouped_checks, sweep_all

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub's "security-severity" property (0.0-10.0) drives its critical/high/medium/low labels.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.1",
}


def _rule(f: Finding) -> dict[str, Any]:
    tags = ["security", f.rule_id.split("-")[1], f.kind.value, *f.cwe]
    return {
        "id": f.rule_id,
        "name": "".join(w.capitalize() for w in f.title.split()[:8] if w.isalnum()) or f.rule_id,
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": f.description},
        "help": {"text": f"{f.remediation}\n\nImpact: {f.impact}"},
        "helpUri": next((r for r in f.references if r.startswith("https://")), None),
        "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY[f.severity]},
    }


def _result(f: Finding, rule_index: int) -> dict[str, Any]:
    message = f"{f.title}: {f.evidence.summary}"
    if f.kind.value == "indicator":
        message += " (heuristic indicator, requires manual validation)"
    result: dict[str, Any] = {
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": LEVEL[f.severity],
        "message": {"text": message},
        "partialFingerprints": {"mcpauditFindingId/v1": f.id},
        "properties": {
            "severity": f.severity.value,
            "kind": f.kind.value,
            "confidence": f.confidence.value,
            "affected": f"{f.affected.type.value}: {f.affected.name}",
            "severityRationale": f.severity_rationale,
        },
    }
    if f.location.file:
        physical: dict[str, Any] = {
            "artifactLocation": {"uri": f.location.file, "uriBaseId": "SRCROOT"}
        }
        if f.location.line:
            region: dict[str, Any] = {"startLine": f.location.line}
            if f.location.column:
                region["startColumn"] = f.location.column
            physical["region"] = region
        location: dict[str, Any] = {"physicalLocation": physical}
        if f.location.pointer:
            location["logicalLocations"] = [
                {"fullyQualifiedName": f.location.pointer, "kind": "member"}
            ]
        result["locations"] = [location]
    if f.suppressed is not None:
        result["suppressions"] = [{"kind": "external", "justification": f.suppressed.justification}]
    return result


def render_sarif(result: ScanResult) -> str:
    rules: dict[str, dict[str, Any]] = {}
    for f in sorted(result.findings, key=lambda x: x.rule_id):
        rules.setdefault(f.rule_id, _rule(f))
    for r in rules.values():
        if r["helpUri"] is None:
            del r["helpUri"]
    index = {rule_id: i for i, rule_id in enumerate(rules)}
    notifications = [
        {
            "level": "error" if g.status is CheckStatus.ERROR else "warning",
            "message": {
                "text": f"{g.rule_id} {'could not be performed' if g.status is CheckStatus.ERROR else 'skipped'}"
                f" for {g.targets} target(s): {g.reason}"
            },
            "descriptor": {"id": g.rule_id},
        }
        for g in grouped_checks(result, [CheckStatus.SKIPPED, CheckStatus.ERROR])
    ]
    notifications += [
        {"level": "warning", "message": {"text": f"{d.code} {d.file or ''}: {d.message}".strip()}}
        for d in result.diagnostics
        if d.code.startswith(("parse.", "decode.", "limit.", "normalise."))
    ]
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCPAudit",
                        "version": result.scanner_version,
                        "semanticVersion": result.scanner_version,
                        "rules": list(rules.values()),
                        "properties": {"ruleset": result.ruleset_version},
                    }
                },
                "automationDetails": {"id": f"mcpaudit/{result.project_id}/{result.scan_id}"},
                "originalUriBaseIds": {
                    "SRCROOT": {"description": {"text": "Root of the scanned project"}}
                },
                "invocations": [
                    {
                        "executionSuccessful": not any(
                            c.status is CheckStatus.ERROR for c in result.checks
                        ),
                        "startTimeUtc": result.started_at.isoformat().replace("+00:00", "Z"),
                        "endTimeUtc": result.finished_at.isoformat().replace("+00:00", "Z"),
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "results": [_result(f, index[f.rule_id]) for f in result.findings],
                "properties": {
                    "riskScore": result.summary.risk_score,
                    "riskRating": result.summary.risk_rating,
                    "scoringVersion": result.summary.scoring_version,
                    "limitations": result.limitations,
                },
            }
        ],
    }
    return json.dumps(sweep_all(sarif), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
