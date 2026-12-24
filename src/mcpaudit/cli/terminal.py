"""Terminal rendering with Rich.

Scanned values are already escaped by the engine (control characters shown as
\\u{XXXX}); here every dynamic string is additionally passed as plain Text or
through rich.markup.escape so it can never be interpreted as Rich markup.
"""

from __future__ import annotations

from rich import box
from rich.console import Console, Group
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from mcpaudit.core.enums import CheckStatus, Kind, Severity
from mcpaudit.core.models import Finding, ScanResult
from mcpaudit.core.redaction import sweep
from mcpaudit.reporting.common import (
    SEVERITY_ORDER,
    check_counts,
    grouped_checks,
    location_text,
    vulndb_line,
)

SEVERITY_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
    "none": "green",
}
MAX_LISTED = 20


def t(text: object, style: str = "") -> Text:
    return Text(sweep(str(text)), style=style)


def sev(value: str) -> Text:
    return Text(value.upper(), style=SEVERITY_STYLE.get(value, ""))


def kind_label(f: Finding) -> str:
    return {"finding": "finding", "indicator": "indicator*", "observation": "observation"}[
        f.kind.value
    ]


def render_header(console: Console, result: ScanResult, target: str) -> None:
    inv = result.inventory
    console.print(
        Text.assemble(
            ("MCPAudit ", "bold"),
            (result.scanner_version, ""),
            " · static scan of ",
            t(target, "bold"),
            " · scan ",
            t(result.scan_id, "dim"),
        )
    )
    console.print(
        t(
            f"Files: {inv.files_examined} examined, {inv.files_parsed} parsed, "
            f"{inv.unrecognised_count} unrecognised · MCP servers: {len(inv.servers)} · tools: "
            f"{inv.tools} · manifests: {inv.dependency_manifests} · rules: {len(result.rules_executed)}",
            "dim",
        )
    )


def short_location(f: Finding) -> str:
    loc = f.location
    return f"{loc.file}:{loc.line}" if loc.line else (loc.file or "(scan)")


def findings_table(findings: list[Finding]) -> Table:
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Title", ratio=3)
    table.add_column("Affected", ratio=2, overflow="fold")
    table.add_column("Location", ratio=2, overflow="fold")
    for f in findings:
        sev_text = sev(f.severity.value)
        if f.kind is Kind.INDICATOR:
            sev_text.append("*")
        elif f.kind is Kind.OBSERVATION:
            sev_text.append(" (obs)", style="dim")
        if f.suppressed:
            sev_text.append(" (suppressed)", style="dim")
        table.add_row(
            sev_text, t(f.rule_id), t(f.title), t(f.affected.name), t(short_location(f), "dim")
        )
    return table


def finding_detail(f: Finding, n: int) -> Group:
    ev = f.evidence
    lines: list[Text | Padding] = [
        Text.assemble(
            f"{n}. ",
            sev(f.severity.value),
            " ",
            t(f.title, "bold"),
            "  ",
            t(f"{f.rule_id} · {f.kind.value} · confidence {f.confidence.value} · {f.id}", "dim"),
        ),
        Text.assemble(
            t("   where: ", "dim"),
            t(location_text(f)),
            t("  affected: ", "dim"),
            t(f"{f.affected.type.value} {f.affected.name}"),
        ),
        Text.assemble(t("   evidence: ", "dim"), t(ev.summary)),
    ]
    if ev.matched:
        lines.append(Text.assemble(t("   matched: ", "dim"), t(ev.matched)))
    if ev.snippet:
        lines.append(Padding(t(ev.snippet, "italic"), (0, 0, 0, 6)))
    for key, value in sorted(ev.context.items()):
        lines.append(Text.assemble(t(f"   {key}: ", "dim"), t(value)))
    if f.kind is Kind.INDICATOR:
        lines.append(t("   heuristic indicator: requires manual validation", "yellow"))
    lines += [
        Text.assemble(t("   why this severity: ", "dim"), t("; ".join(f.severity_rationale))),
        Text.assemble(t("   impact: ", "dim"), t(f.impact)),
        Text.assemble(t("   fix: ", "dim"), t(f.remediation, "green")),
    ]
    if f.references:
        lines.append(Text.assemble(t("   refs: ", "dim"), t(", ".join(f.references[:4]), "dim")))
    if f.suppressed:
        lines.append(t(f"   suppressed: {f.suppressed.justification}", "dim"))
    return Group(*lines, Text(""))


def render_result(console: Console, result: ScanResult, *, verbose: bool) -> None:
    findings = result.findings
    console.print()
    if findings:
        console.print(findings_table(findings))
        if verbose:
            console.print(t("Details", "bold"))
            for n, f in enumerate(findings, 1):
                console.print(finding_detail(f, n))
        else:
            console.print(
                t(
                    "* heuristic indicator: needs manual validation. (obs) observation: "
                    "informational. --verbose shows evidence, rationale and remediation.",
                    "dim",
                )
            )
    else:
        console.print(t("No findings.", "green"))

    counts = check_counts(result)
    console.print(
        Text.assemble(
            ("Checks: ", "bold"),
            (f"{counts['passed']} passed", "green"),
            " · ",
            (f"{counts['failed']} with findings", "red" if counts["failed"] else ""),
            " · ",
            (f"{counts['skipped']} skipped", "yellow" if counts["skipped"] else ""),
            " · ",
            (f"{counts['error']} could not be performed", "bold red" if counts["error"] else ""),
            " · ",
            (f"{counts['not_applicable']} not applicable", "dim"),
        )
    )
    for g in grouped_checks(result, [CheckStatus.SKIPPED, CheckStatus.ERROR]):
        style = "red" if g.status is CheckStatus.ERROR else "yellow"
        label = "NOT PERFORMED" if g.status is CheckStatus.ERROR else "SKIPPED"
        console.print(
            Text.assemble(
                "  ",
                (label, style),
                " ",
                t(g.rule_id),
                ": ",
                t(g.reason),
                t(f" ({g.targets} target(s))", "dim"),
            )
        )

    problems = [d for d in result.diagnostics if not d.code.startswith("skip.symlink")]
    if problems:
        console.print(
            Text.assemble(("Input problems: ", "bold"), f"{len(problems)} file(s) or limits")
        )
        shown = problems if verbose else problems[:MAX_LISTED]
        for d in shown:
            console.print(
                Text.assemble(
                    "  ",
                    t(d.code, "yellow"),
                    " ",
                    t(d.file or "", "bold"),
                    " ",
                    t(d.message, "dim"),
                )
            )
        if len(problems) > len(shown):
            console.print(t(f"  ... {len(problems) - len(shown)} more (use --verbose)", "dim"))
    unrec = result.inventory.unrecognised_files
    if unrec:
        console.print(
            Text.assemble(
                ("Unrecognised: ", "bold"),
                f"{result.inventory.unrecognised_count} parsed file(s) contained no "
                "supported MCP structure",
            )
        )
        shown_u = unrec if verbose else unrec[:5]
        for path in shown_u:
            console.print(Text.assemble("  ", t(path, "dim")))
        if len(unrec) > len(shown_u):
            console.print(t(f"  ... {len(unrec) - len(shown_u)} more (use --verbose)", "dim"))
    vstyle = (
        "yellow"
        if not (result.vulndb and result.vulndb.available) or result.vulndb.stale
        else "dim"
    )
    console.print(Text.assemble(("Vulnerability data: ", "bold"), t(vulndb_line(result), vstyle)))
    s = result.summary
    parts: list[Text | str] = [
        Text("Risk: ", style="bold"),
        sev(s.risk_rating),
        f"  score {s.risk_score}/100  ",
    ]
    for level in SEVERITY_ORDER:
        n = getattr(s.counts, level.value)
        parts += [
            Text(f"{level.value} {n}", style=SEVERITY_STYLE[level.value] if n else "dim"),
            "  ",
        ]
    if s.suppressed:
        parts.append(Text(f"suppressed {s.suppressed}", style="dim"))
    console.print(Text.assemble(*parts))


def render_gate(console: Console, failures: list[Finding], fail_on: Severity | None) -> None:
    if fail_on is None:
        console.print(t("Gate: disabled (--fail-on none)", "dim"))
    elif failures:
        console.print(
            Text.assemble(
                ("Gate: FAIL ", "bold red"),
                f"{len(failures)} result(s) at or above {fail_on.value}",
            )
        )
    else:
        console.print(
            Text.assemble(("Gate: PASS ", "bold green"), f"nothing at or above {fail_on.value}")
        )


def quiet_line(result: ScanResult, failures: list[Finding], fail_on: Severity | None) -> str:
    c = result.summary.counts
    gate = "disabled" if fail_on is None else ("FAIL" if failures else "PASS")
    skipped = check_counts(result)["skipped"]
    return escape(
        f"mcpaudit: gate {gate}; critical {c.critical}, high {c.high}, medium {c.medium}, "
        f"low {c.low}, info {c.info}; skipped checks {skipped}; scan {result.scan_id}"
    )
