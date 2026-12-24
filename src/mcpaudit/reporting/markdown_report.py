"""Markdown report. Untrusted text is HTML-escaped and Markdown-escaped; evidence
goes in code fences longer than any backtick run inside it (THREAT_MODEL T-07)."""

from __future__ import annotations

import html
import re

from mcpaudit.core.enums import CheckStatus
from mcpaudit.core.models import Finding, ScanResult
from mcpaudit.core.redaction import sweep
from mcpaudit.reporting.common import (
    MAX_REPORT_ITEMS,
    SEVERITY_ORDER,
    active,
    check_counts,
    grouped_checks,
    location_text,
    remediation_summary,
    vulndb_line,
)

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|~>-])")


def md(text: str) -> str:
    """Escape untrusted text for inline Markdown (also neutralises raw HTML)."""
    escaped = html.escape(sweep(text), quote=False)
    return _MD_SPECIAL.sub(r"\\\1", escaped).replace("\n", " ")


def code_block(text: str) -> str:
    text = sweep(text)
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def _finding_section(f: Finding, n: int) -> list[str]:
    out = [
        "",
        f"### {n}. [{f.severity.value.upper()}] {md(f.title)}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Finding ID | `{f.id}` |",
        f"| Rule | {f.rule_id} |",
        f"| Kind | {f.kind.value}{' (manual validation required)' if f.kind.value == 'indicator' else ''} |",
        f"| Severity | {f.severity.value} |",
        f"| Confidence | {f.confidence.value} |",
        f"| Affected | {f.affected.type.value}: {md(f.affected.name)} |",
        f"| Location | {md(location_text(f))} |",
    ]
    if f.suppressed:
        out.append(f"| Suppressed | {md(f.suppressed.justification)} |")
    out += ["", f"**Evidence:** {md(f.evidence.summary)}"]
    if f.evidence.matched:
        out += ["", f"Matched: `{md(f.evidence.matched)}`"]
    if f.evidence.snippet:
        out += ["", code_block(f.evidence.snippet)]
    for key, value in sorted(f.evidence.context.items()):
        out.append(f"- {md(key)}: {md(value)}")
    out += [
        "",
        f"**Description:** {md(f.description)}",
        "",
        f"**Impact:** {md(f.impact)}",
        "",
        f"**Remediation:** {md(f.remediation)}",
        "",
        "**Severity rationale:** " + "; ".join(md(r) for r in f.severity_rationale),
    ]
    refs = [r for r in f.references if r.startswith(("https://", "http://"))]
    if refs:
        out += ["", "**References:** " + ", ".join(f"<{html.escape(r)}>" for r in refs)]
    return out


def render_markdown(result: ScanResult) -> str:
    s = result.summary
    counts = check_counts(result)
    findings = result.findings[:MAX_REPORT_ITEMS]
    out = [
        f"# MCPAudit report: {md(result.project_id)}",
        "",
        "| | |",
        "|---|---|",
        f"| Scan ID | `{md(result.scan_id)}` |",
        f"| Started | {result.started_at.isoformat()} |",
        f"| Finished | {result.finished_at.isoformat()} |",
        f"| Scanner version | {md(result.scanner_version)} |",
        f"| Rule set | {md(result.ruleset_version)} ({len(result.rules_executed)} rules) |",
        f"| Scan mode | {result.mode.value} |",
        f"| Scoring | {s.scoring_version} |",
        f"| Vulnerability data | {md(vulndb_line(result))} |",
        "",
        "## Summary",
        "",
        f"**Risk rating: {s.risk_rating.upper()}** · risk score {s.risk_score}/100 "
        f"(points {s.points})",
        "",
        "| Severity | Count |",
        "|---|---|",
        *[f"| {sev.value} | {getattr(s.counts, sev.value)} |" for sev in SEVERITY_ORDER],
        "",
        f"Results by kind: {s.counts_by_kind.get('finding', 0)} findings, "
        f"{s.counts_by_kind.get('indicator', 0)} indicators (manual validation required), "
        f"{s.counts_by_kind.get('observation', 0)} observations; {s.suppressed} suppressed.",
        "",
        "| Check status | Count |",
        "|---|---|",
        *[f"| {k.replace('_', ' ')} | {v} |" for k, v in counts.items()],
        "",
        f"Files examined: {result.inventory.files_examined}, parsed: "
        f"{result.inventory.files_parsed}, MCP servers recognised: {len(result.inventory.servers)}, "
        f"tools: {result.inventory.tools}, manifests: {result.inventory.dependency_manifests}, "
        f"unrecognised files: {result.inventory.unrecognised_count}.",
    ]
    if not result.findings:
        out += [
            "",
            "No findings. Review the skipped checks and limitations below before "
            "treating this as a clean result.",
        ]
    else:
        out += [
            "",
            "## Findings",
            "",
            "| # | Severity | Kind | Rule | Title | Location |",
            "|---|---|---|---|---|---|",
        ]
        for n, f in enumerate(findings, 1):
            sup = " (suppressed)" if f.suppressed else ""
            out.append(
                f"| {n} | {f.severity.value}{sup} | {f.kind.value} | {f.rule_id} | "
                f"{md(f.title)} | {md(location_text(f))} |"
            )
        out += ["", "## Finding details"]
        for n, f in enumerate(findings, 1):
            out += _finding_section(f, n)
    items = remediation_summary(result)
    if items:
        out += ["", "## Remediation summary", ""]
        out += [
            f"- **{i.rule_id}** ({i.severity.value}, {i.occurrences}x) {md(i.title)}: "
            f"{md(i.remediation)}"
            for i in items
        ]
    not_run = grouped_checks(result, [CheckStatus.SKIPPED, CheckStatus.ERROR])
    out += ["", "## Checks skipped or not performed", ""]
    if not_run:
        out += ["| Rule | Status | Reason | Targets |", "|---|---|---|---|"]
        out += [
            f"| {g.rule_id} | {g.status.value} | {md(g.reason)} | {g.targets} |" for g in not_run
        ]
    else:
        out.append("None.")
    if result.diagnostics:
        out += ["", "## Input diagnostics", "", "| Code | File | Message |", "|---|---|---|"]
        out += [
            f"| {md(d.code)} | {md(d.file or '')} | {md(d.message)} |"
            for d in result.diagnostics[:MAX_REPORT_ITEMS]
        ]
    if result.inventory.unrecognised_files:
        out += [
            "",
            "## Unrecognised files",
            "",
            "Parsed successfully but no supported MCP structure was recognised:",
            "",
        ]
        out += [f"- {md(p)}" for p in result.inventory.unrecognised_files]
    if result.inventory.servers:
        out += [
            "",
            "## MCP servers recognised",
            "",
            "| Server | Transport | Client format | Location |",
            "|---|---|---|---|",
        ]
        out += [
            f"| {md(sv.name)} | {sv.transport.value} | {md(sv.client_format)} | "
            f"{md(sv.location.file)}:{sv.location.line or ''} |"
            for sv in result.inventory.servers
        ]
    out += ["", "## Limitations", ""]
    out += [f"- {md(x)}" for x in result.limitations]
    out += ["", "## Rules executed", "", ", ".join(result.rules_executed) or "none", ""]
    return "\n".join(out)


__all__ = ["active", "md", "render_markdown"]
