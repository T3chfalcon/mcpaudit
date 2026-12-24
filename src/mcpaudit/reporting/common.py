"""Report helpers shared by every output format.

Reports are built from a ScanResult only, so they show exactly what the
engine produced (no recomputation, no invented data). Every string goes
through the final redaction sweep (ARCHITECTURE.md section 8, layer 3).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from mcpaudit.core.enums import CheckStatus, Severity
from mcpaudit.core.models import CheckResult, Finding, ScanResult
from mcpaudit.core.redaction import sweep
from mcpaudit.core.scoring import counts_toward_rating

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
MAX_REPORT_ITEMS = 5000


def sweep_all(value: Any) -> Any:
    """Apply the redaction sweep to every string in a JSON-like structure."""
    if isinstance(value, str):
        return sweep(value)
    if isinstance(value, dict):
        return {sweep(str(k)): sweep_all(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sweep_all(v) for v in value]
    return value


def check_counts(result: ScanResult) -> dict[str, int]:
    counts = Counter(c.status.value for c in result.checks)
    return {s.value: counts.get(s.value, 0) for s in CheckStatus}


@dataclass(frozen=True)
class GroupedCheck:
    rule_id: str
    status: CheckStatus
    reason: str
    targets: int


def grouped_checks(result: ScanResult, statuses: Iterable[CheckStatus]) -> list[GroupedCheck]:
    """Skipped/errored checks grouped by (rule, status, reason) with a target count."""
    wanted = set(statuses)
    groups: Counter[tuple[str, CheckStatus, str]] = Counter()
    for c in result.checks:
        if c.status in wanted:
            groups[(c.rule_id, c.status, c.reason or "")] += 1
    return [
        GroupedCheck(r, s, why, n)
        for (r, s, why), n in sorted(groups.items(), key=lambda kv: kv[0][0])
    ]


def active(findings: Iterable[Finding]) -> list[Finding]:
    return [f for f in findings if f.suppressed is None]


def gate_failures(result: ScanResult, fail_on: Severity | None) -> list[Finding]:
    """Findings that fail a CI gate: unsuppressed, at/above the threshold, and either
    deterministic findings or indicators with at least medium confidence (D-12)."""
    if fail_on is None:
        return []
    return [
        f
        for f in active(result.findings)
        if f.severity.rank >= fail_on.rank and counts_toward_rating(f.kind, f.confidence)
    ]


def errored_checks(result: ScanResult) -> list[CheckResult]:
    return [c for c in result.checks if c.status is CheckStatus.ERROR]


@dataclass(frozen=True)
class RemediationItem:
    rule_id: str
    title: str
    severity: Severity
    remediation: str
    occurrences: int


def remediation_summary(result: ScanResult) -> list[RemediationItem]:
    by_rule: dict[str, list[Finding]] = {}
    for f in active(result.findings):
        by_rule.setdefault(f.rule_id, []).append(f)
    items = [
        RemediationItem(
            rule_id,
            fs[0].title,
            max((f.severity for f in fs), key=lambda s: s.rank),
            fs[0].remediation,
            len(fs),
        )
        for rule_id, fs in by_rule.items()
    ]
    return sorted(items, key=lambda i: (-i.severity.rank, i.rule_id))


def vulndb_line(result: ScanResult) -> str:
    v = result.vulndb
    if v is None or not v.available:
        return "not installed: known-vulnerability checks (MCP-DEP-001) were SKIPPED, not passed"
    when = v.snapshot_at.isoformat() if v.snapshot_at else "unknown date"
    stale = " (STALE: older than 7 days)" if v.stale else ""
    return f"{v.source or 'OSV'} snapshot from {when}{stale}"


def location_text(f: Finding) -> str:
    loc = f.location
    where = loc.file or "(scan)"
    if loc.line:
        where += f":{loc.line}"
    if loc.pointer:
        where += f" {loc.pointer}"
    return where
