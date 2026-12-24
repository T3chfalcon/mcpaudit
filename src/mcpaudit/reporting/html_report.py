"""Self-contained HTML report.

No scripts, no external resources, a restrictive Content-Security-Policy, and
every dynamic value passed through html.escape (THREAT_MODEL T-07). Links are
emitted only for http(s) rule references, never for scanned content.
"""

from __future__ import annotations

from html import escape

from mcpaudit.core.enums import CheckStatus
from mcpaudit.core.models import Finding, ScanResult
from mcpaudit.core.redaction import sweep
from mcpaudit.reporting.common import (
    MAX_REPORT_ITEMS,
    SEVERITY_ORDER,
    check_counts,
    grouped_checks,
    location_text,
    remediation_summary,
    vulndb_line,
)

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'"

CSS = """
:root { --fg:#1b1f24; --muted:#57606a; --bg:#ffffff; --panel:#f6f8fa; --border:#d0d7de;
  --critical:#a40e26; --high:#cf222e; --medium:#9a6700; --low:#0969da; --info:#57606a; }
@media (prefers-color-scheme: dark) { :root { --fg:#e6edf3; --muted:#9198a1; --bg:#0d1117;
  --panel:#161b22; --border:#30363d; --critical:#ff7b72; --high:#ffa198; --medium:#d29922;
  --low:#58a6ff; --info:#9198a1; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
  font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 24px 16px 64px; }
h1 { font-size: 22px; margin: 0 0 4px; } h2 { font-size: 17px; margin: 32px 0 8px;
  border-bottom:1px solid var(--border); padding-bottom:4px; } h3 { font-size: 15px; margin: 0; }
.muted { color: var(--muted); }
table { border-collapse: collapse; width: 100%; margin: 8px 0; display:block; overflow-x:auto; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border);
  vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
.sev { font-weight: 700; text-transform: uppercase; font-size: 12px; }
.sev-critical { color: var(--critical); } .sev-high { color: var(--high); }
.sev-medium { color: var(--medium); } .sev-low { color: var(--low); } .sev-info { color: var(--info); }
.cards { display:flex; flex-wrap:wrap; gap:8px; margin: 12px 0; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:6px;
  padding:8px 12px; min-width: 110px; }
.card b { display:block; font-size: 20px; }
details { background:var(--panel); border:1px solid var(--border); border-radius:6px;
  margin:8px 0; padding:8px 12px; }
summary { cursor: pointer; }
pre { background:var(--bg); border:1px solid var(--border); border-radius:6px; padding:8px;
  overflow-x:auto; white-space: pre-wrap; word-break: break-word; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
dl { display:grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 8px 0; }
dt { color: var(--muted); }
"""


def e(text: object) -> str:
    return escape(sweep(str(text)), quote=True)


def _sev(sev: str) -> str:
    return f'<span class="sev sev-{e(sev)}">{e(sev)}</span>'


def _finding(f: Finding, n: int) -> str:
    ev = f.evidence
    rows = [
        ("Finding ID", f"<code>{e(f.id)}</code>"),
        ("Rule", e(f.rule_id)),
        (
            "Kind",
            e(f.kind.value)
            + (" (manual validation required)" if f.kind.value == "indicator" else ""),
        ),
        ("Confidence", e(f.confidence.value)),
        ("Affected", f"{e(f.affected.type.value)}: {e(f.affected.name)}"),
        ("Location", f"<code>{e(location_text(f))}</code>"),
        ("Evidence", e(ev.summary)),
    ]
    if ev.matched:
        rows.append(("Matched", f"<code>{e(ev.matched)}</code>"))
    rows += [(e(k), e(v)) for k, v in sorted(ev.context.items())]
    if f.suppressed:
        rows.append(("Suppressed", e(f.suppressed.justification)))
    rows += [
        ("Description", e(f.description)),
        ("Impact", e(f.impact)),
        ("Remediation", e(f.remediation)),
        ("Severity rationale", "<br>".join(e(r) for r in f.severity_rationale)),
    ]
    refs = [r for r in f.references if r.startswith(("https://", "http://"))]
    if refs:
        rows.append(
            (
                "References",
                "<br>".join(f'<a href="{e(r)}" rel="noopener noreferrer">{e(r)}</a>' for r in refs),
            )
        )
    body = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows)
    snippet = f"<pre><code>{e(ev.snippet)}</code></pre>" if ev.snippet else ""
    return (
        f"<details><summary>{n}. {_sev(f.severity.value)} {e(f.title)} "
        f'<span class="muted">{e(location_text(f))}</span></summary><dl>{body}</dl>'
        f"{snippet}</details>"
    )


def render_html(result: ScanResult) -> str:
    s = result.summary
    counts = check_counts(result)
    findings = result.findings[:MAX_REPORT_ITEMS]
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="referrer" content="no-referrer">',
        f"<title>MCPAudit report: {e(result.project_id)}</title><style>{CSS}</style></head><body><main>",
        f"<h1>MCPAudit report: {e(result.project_id)}</h1>",
        f'<p class="muted">Scan {e(result.scan_id)} · {e(result.started_at.isoformat())} · '
        f"MCPAudit {e(result.scanner_version)} · {e(result.ruleset_version)} "
        f"({len(result.rules_executed)} rules) · mode {e(result.mode.value)} · {e(s.scoring_version)}</p>",
        f"<p>Vulnerability data: {e(vulndb_line(result))}</p>",
        '<h2>Summary</h2><div class="cards">',
        f'<div class="card">Risk rating<b>{_sev(s.risk_rating)}</b></div>',
        f'<div class="card">Risk score<b>{s.risk_score}/100</b></div>',
        *[
            f'<div class="card">{_sev(sev.value)}<b>{getattr(s.counts, sev.value)}</b></div>'
            for sev in SEVERITY_ORDER
        ],
        "</div>",
        f"<p>{s.counts_by_kind.get('finding', 0)} findings, {s.counts_by_kind.get('indicator', 0)} "
        f"indicators (manual validation required), {s.counts_by_kind.get('observation', 0)} "
        f"observations, {s.suppressed} suppressed.</p>",
        "<table><tr><th>Check status</th><th>Count</th></tr>",
        *[f"<tr><td>{e(k.replace('_', ' '))}</td><td>{v}</td></tr>" for k, v in counts.items()],
        "</table>",
        f'<p class="muted">Files examined {result.inventory.files_examined}, parsed '
        f"{result.inventory.files_parsed}, MCP servers {len(result.inventory.servers)}, tools "
        f"{result.inventory.tools}, manifests {result.inventory.dependency_manifests}, unrecognised "
        f"{result.inventory.unrecognised_count}.</p>",
    ]
    parts.append("<h2>Findings</h2>")
    if findings:
        parts.append(
            "<table><tr><th>#</th><th>Severity</th><th>Kind</th><th>Rule</th><th>Title</th>"
            "<th>Location</th></tr>"
        )
        parts += [
            f"<tr><td>{n}</td><td>{_sev(f.severity.value)}{' (suppressed)' if f.suppressed else ''}"
            f"</td><td>{e(f.kind.value)}</td><td>{e(f.rule_id)}</td><td>{e(f.title)}</td>"
            f"<td><code>{e(location_text(f))}</code></td></tr>"
            for n, f in enumerate(findings, 1)
        ]
        parts.append("</table><h2>Finding details</h2>")
        parts += [_finding(f, n) for n, f in enumerate(findings, 1)]
    else:
        parts.append(
            "<p>No findings. Review skipped checks and limitations before treating this as "
            "a clean result.</p>"
        )
    items = remediation_summary(result)
    if items:
        parts.append(
            "<h2>Remediation summary</h2><table><tr><th>Rule</th><th>Severity</th>"
            "<th>Count</th><th>Action</th></tr>"
        )
        parts += [
            f"<tr><td>{e(i.rule_id)}</td><td>{_sev(i.severity.value)}</td><td>{i.occurrences}</td>"
            f"<td>{e(i.remediation)}</td></tr>"
            for i in items
        ]
        parts.append("</table>")
    not_run = grouped_checks(result, [CheckStatus.SKIPPED, CheckStatus.ERROR])
    parts.append("<h2>Checks skipped or not performed</h2>")
    if not_run:
        parts.append("<table><tr><th>Rule</th><th>Status</th><th>Reason</th><th>Targets</th></tr>")
        parts += [
            f"<tr><td>{e(g.rule_id)}</td><td>{e(g.status.value)}</td><td>{e(g.reason)}</td>"
            f"<td>{g.targets}</td></tr>"
            for g in not_run
        ]
        parts.append("</table>")
    else:
        parts.append("<p>None.</p>")
    if result.diagnostics:
        parts.append(
            "<h2>Input diagnostics</h2><table><tr><th>Code</th><th>File</th><th>Message</th></tr>"
        )
        parts += [
            f"<tr><td>{e(d.code)}</td><td>{e(d.file or '')}</td><td>{e(d.message)}</td></tr>"
            for d in result.diagnostics[:MAX_REPORT_ITEMS]
        ]
        parts.append("</table>")
    if result.inventory.unrecognised_files:
        parts.append(
            "<h2>Unrecognised files</h2><p>Parsed, but no supported MCP structure was "
            "recognised:</p><ul>"
        )
        parts += [f"<li><code>{e(p)}</code></li>" for p in result.inventory.unrecognised_files]
        parts.append("</ul>")
    if result.inventory.servers:
        parts.append(
            "<h2>MCP servers recognised</h2><table><tr><th>Server</th><th>Transport</th>"
            "<th>Client format</th><th>Location</th></tr>"
        )
        parts += [
            f"<tr><td>{e(sv.name)}</td><td>{e(sv.transport.value)}</td><td>{e(sv.client_format)}"
            f"</td><td><code>{e(sv.location.file)}:{sv.location.line or ''}</code></td></tr>"
            for sv in result.inventory.servers
        ]
        parts.append("</table>")
    parts.append("<h2>Limitations</h2><ul>")
    parts += [f"<li>{e(x)}</li>" for x in result.limitations]
    parts.append("</ul><h2>Rules executed</h2>")
    parts.append(f'<p class="muted">{e(", ".join(result.rules_executed) or "none")}</p>')
    parts.append("</main></body></html>\n")
    return "\n".join(parts)
