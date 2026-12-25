"""`mcpaudit` command-line interface.

Exit codes (stable, for CI/CD):
  0  scan completed and nothing failed the --fail-on gate
  1  scan completed and results at or above --fail-on were found
  2  usage error (bad option, unknown rule, unsupported mode)
  3  scan or command could not be completed (missing target, nothing scannable,
     unreadable input, write failure, database error; with --strict also rule errors)
  130 interrupted (Ctrl-C)

The CLI only orchestrates: discovery, detection, scoring and redaction live in
the engine; report formats in mcpaudit.reporting.
"""

from __future__ import annotations

import difflib
import json
import platform
import sys
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from mcpaudit import __version__
from mcpaudit.ai import AiError, AiExplanation, AiRefusedError, Explainer
from mcpaudit.baseline import BaselineError, load_baseline
from mcpaudit.cli import storage, terminal
from mcpaudit.core.enums import Category, Kind, ScanMode, Severity
from mcpaudit.core.limits import Limits
from mcpaudit.core.models import ScanResult
from mcpaudit.engine import Engine, ScanRequest, ruleset_version
from mcpaudit.ingest.adapters.mcp_config import CLIENT_FORMATS
from mcpaudit.persistence import ExplanationView, ScanStore, StoreError
from mcpaudit.reporting import RENDERERS
from mcpaudit.reporting.common import errored_checks, gate_failures
from mcpaudit.rules import builtin_registry
from mcpaudit.rules.catalogue import render_markdown as render_catalogue
from mcpaudit.rules.catalogue import rule_to_dict
from mcpaudit.vulndb.store import (
    ECOSYSTEMS,
    OsvStore,
    VulnDbError,
    import_records,
    is_stale,
    records_from_path,
)

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_FAILED, EXIT_INTERRUPTED = 0, 1, 2, 3, 130

app = typer.Typer(
    name="mcpaudit",
    help="Deterministic security auditing for MCP server configurations, tool metadata and dependencies.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,  # Typer's pretty tracebacks print local variables (may hold secrets)
    context_settings={"help_option_names": ["-h", "--help"]},
)
rules_app = typer.Typer(help="Inspect the detection rules.", no_args_is_help=True)
db_app = typer.Typer(help="Manage the offline vulnerability database (OSV).", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(db_app, name="db")

out = Console(highlight=False, soft_wrap=False)
err = Console(stderr=True, highlight=False)


class ScanFormat(StrEnum):
    text = "text"
    json = "json"
    markdown = "markdown"
    html = "html"
    sarif = "sarif"


class ListFormat(StrEnum):
    text = "text"
    json = "json"
    markdown = "markdown"


class FailOn(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"
    none = "none"


class Ecosystem(StrEnum):
    npm = "npm"
    pypi = "pypi"
    all = "all"


def fail(message: str, code: int = EXIT_FAILED) -> NoReturn:
    err.print(Text.assemble(("error: ", "bold red"), terminal.t(message)))
    raise typer.Exit(code)


def warn(message: str) -> None:
    err.print(Text.assemble(("warning: ", "bold yellow"), terminal.t(message)))


def _configure_color(no_color: bool) -> None:
    if no_color:
        out.no_color = True
        err.no_color = True


def _resolve_rules(
    categories: list[str], rules: list[str], exclude: list[str]
) -> tuple[list[str] | None, list[str]]:
    registry = builtin_registry()
    known = set(registry.ids())
    include: list[str] = []
    for c in categories:
        code = c.strip().upper().removeprefix("MCP-")
        if code not in {x.value for x in Category}:
            fail(
                f"unknown category {c!r}; choose from {', '.join(x.value for x in Category)}",
                EXIT_USAGE,
            )
        include.append(f"MCP-{code}")
    for r in [*rules, *exclude]:
        if r.upper() not in known:
            hint = difflib.get_close_matches(r.upper(), sorted(known), n=1)
            fail(f"unknown rule {r!r}" + (f"; did you mean {hint[0]}?" if hint else ""), EXIT_USAGE)
    include += [r.upper() for r in rules]
    return (include or None), [r.upper() for r in exclude]


def _open_vulndb(db_dir: Path | None) -> OsvStore:
    return OsvStore(db_dir or storage.default_db_dir())


def _write_output(path: Path, text: str, force: bool) -> None:
    if path.exists() and path.is_dir():
        fail(f"output path {path} is a directory")
    try:
        storage.write_private(path, text, overwrite=force)
    except storage.StorageError as exc:
        fail(str(exc))


# --------------------------------------------------------------------------- version
@app.command()
def version(
    fmt: Annotated[
        ListFormat, typer.Option("--format", "-f", help="text or json")
    ] = ListFormat.text,
) -> None:
    """Show MCPAudit, rule-set and runtime versions."""
    rules = list(builtin_registry())
    info = {
        "mcpaudit": __version__,
        "ruleset": ruleset_version(rules),
        "rules": len(rules),
        "python": platform.python_version(),
        "report_schema": ScanResult.model_fields["schema_version"].default,
    }
    if fmt is ListFormat.json:
        out.print_json(json.dumps(info))
    else:
        out.print(
            f"mcpaudit {info['mcpaudit']} (rule set {info['ruleset']}, {info['rules']} rules, "
            f"report schema {info['report_schema']}, Python {info['python']})",
            markup=False,
        )


# --------------------------------------------------------------------------- scan
@app.command()
def scan(  # noqa: PLR0915 - option validation and output routing in one place
    target: Annotated[
        Path, typer.Argument(help="MCP configuration file or project directory to scan.")
    ],
    fmt: Annotated[
        ScanFormat, typer.Option("--format", "-f", help="Output format.")
    ] = ScanFormat.text,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to this file.")
    ] = None,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite an existing --output file.")
    ] = False,
    fail_on: Annotated[
        FailOn, typer.Option("--fail-on", help="Lowest severity that fails the gate (exit 1).")
    ] = FailOn.high,
    strict: Annotated[
        bool, typer.Option("--strict", help="Exit 3 if any check could not be performed.")
    ] = False,
    category: Annotated[
        list[str],
        typer.Option(
            "--category",
            "-c",
            help="Only run a category (CFG, SEC, TOOL, INJ, DEP, TRN, AUTH). Repeatable.",
        ),
    ] = [],  # noqa: B006
    rule: Annotated[
        list[str], typer.Option("--rule", "-r", help="Only run this rule ID. Repeatable.")
    ] = [],  # noqa: B006
    exclude_rule: Annotated[
        list[str], typer.Option("--exclude-rule", help="Skip this rule ID. Repeatable.")
    ] = [],  # noqa: B006
    client_format: Annotated[
        str,
        typer.Option(
            "--client-format",
            help=f"Interpret mcpServers maps as this client's format instead of detecting it: {', '.join(CLIENT_FORMATS)}.",
        ),
    ] = "auto",
    exclude: Annotated[
        list[str], typer.Option("--exclude", help="Glob of relative paths to skip. Repeatable.")
    ] = [],  # noqa: B006
    baseline: Annotated[
        Path | None,
        typer.Option("--baseline", help="Suppression baseline JSON (never auto-loaded)."),
    ] = None,
    db_dir: Annotated[Path | None, typer.Option("--db-dir", help="OSV database directory.")] = None,
    mode: Annotated[
        str, typer.Option("--mode", help="Scan mode. Only 'static' is available.")
    ] = "static",
    scan_id: Annotated[
        str | None, typer.Option("--scan-id", help="Fixed scan ID (reproducible reports).")
    ] = None,
    project_id: Annotated[
        str | None, typer.Option("--project-id", help="Project name shown in reports.")
    ] = None,
    save: Annotated[
        bool,
        typer.Option(
            "--save/--no-save",
            help="Record the redacted result in the scan history (used by `report`, `history compare` and MCP-TOOL-010).",
        ),
    ] = True,
    allow_empty: Annotated[
        bool,
        typer.Option("--allow-empty", help="Exit 0 instead of 3 when nothing scannable is found."),
    ] = False,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show evidence, rationale and remediation.")
    ] = False,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Print a single summary line.")
    ] = False,
    no_color: Annotated[
        bool, typer.Option("--no-color", help="Disable colour (NO_COLOR is also honoured).")
    ] = False,
) -> None:
    """Scan an MCP configuration file or a project directory (static analysis only).

    Nothing found in the scanned files is executed, installed or contacted.
    """
    _configure_color(no_color)
    if verbose and quiet:
        fail("--verbose and --quiet cannot be combined", EXIT_USAGE)
    if mode != ScanMode.STATIC.value:
        fail(f"scan mode {mode!r} is not available in this version (only 'static')", EXIT_USAGE)
    if client_format != "auto" and client_format not in CLIENT_FORMATS:
        fail(
            f"unknown --client-format {client_format!r}; choose auto or one of {', '.join(CLIENT_FORMATS)}",
            EXIT_USAGE,
        )
    if scan_id is not None and not storage.valid_scan_id(scan_id):
        fail("--scan-id may contain letters, digits, '.', '_' and '-' (max 64)", EXIT_USAGE)
    if not target.exists():
        fail(f"target not found: {target}")
    include, excluded = _resolve_rules(category, rule, exclude_rule)
    baseline_obj = None
    if baseline is not None:
        try:
            baseline_obj = load_baseline(baseline)
        except BaselineError as exc:
            fail(f"baseline: {exc}")
    threshold = None if fail_on is FailOn.none else Severity(fail_on.value)
    report_to_stdout = fmt is not ScanFormat.text and output is None

    status = None
    if not quiet and not report_to_stdout and err.is_terminal:
        status = err.status("scanning", spinner="dots")
        status.start()

    def progress(message: str) -> None:
        if status is not None:
            status.update(message)

    # Scan history: earlier tool definitions of this project feed MCP-TOOL-010.
    history = None
    previous: tuple[str, dict[str, str]] | None = None
    try:
        history = storage.open_history(create=save)
        if history is not None:
            previous = history.latest_tool_hashes(storage.project_name(target, project_id))
    except storage.StorageError as exc:
        warn(f"{exc}; continuing without scan history")
        history = None

    try:
        engine = Engine(vulndb=_open_vulndb(db_dir), progress=progress)
        result = engine.scan(
            ScanRequest(
                target=target,
                include_rules=include,
                exclude_rules=excluded,
                exclude_globs=exclude,
                baseline=baseline_obj,
                scan_id=scan_id,
                project_id=project_id,
                client_format=None if client_format == "auto" else client_format,
                limits=Limits(),
                previous_tools=previous[1] if previous else None,
                previous_scan_id=previous[0] if previous else None,
            )
        )
    finally:
        if status is not None:
            status.stop()

    failures = gate_failures(result, threshold)
    saved = False
    if save and history is not None:
        try:
            history.save(result, source="cli")
            history.purge()  # apply the retention setting
            saved = True
        except Exception as exc:
            warn(f"result not saved to history ({type(exc).__name__})")

    # Report output
    if fmt is not ScanFormat.text:
        text = RENDERERS[fmt.value](result)
        if output is not None:
            _write_output(output, text, force)
        else:
            sys.stdout.write(text)
            sys.stdout.flush()
    elif output is not None:
        fail("--output needs --format json, markdown, html or sarif", EXIT_USAGE)

    # Terminal summary (stderr when stdout carries a report)
    console = err if report_to_stdout else out
    if quiet:
        console.print(
            terminal.quiet_line(result, failures, threshold), markup=False, soft_wrap=True
        )
    elif not report_to_stdout:
        terminal.render_header(console, result, str(target))
        terminal.render_result(console, result, verbose=verbose)
        terminal.render_gate(console, failures, threshold)
        if output is not None:
            console.print(Text.assemble(("Report: ", "bold"), terminal.t(str(output))))
        if saved:
            console.print(
                terminal.t(
                    f"Saved as scan {result.scan_id} (mcpaudit report {result.scan_id})", "dim"
                )
            )

    fatal = [d for d in result.diagnostics if d.code == "io.root_missing"]
    if fatal:
        fail("target could not be read")
    if result.inventory.files_parsed == 0 and not allow_empty:
        fail(
            "no supported files could be scanned (see input problems above); "
            "use --allow-empty to accept an empty scan"
        )
    if strict and errored_checks(result):
        fail(f"{len(errored_checks(result))} check(s) could not be performed (--strict)")
    raise typer.Exit(EXIT_FINDINGS if failures else EXIT_OK)


# --------------------------------------------------------------------------- report
@app.command()
def report(
    ref: Annotated[
        str | None, typer.Argument(help="Saved scan ID, or path to a JSON report.")
    ] = None,
    fmt: Annotated[
        ScanFormat, typer.Option("--format", "-f", help="Output format.")
    ] = ScanFormat.markdown,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write to this file.")
    ] = None,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite an existing --output file.")
    ] = False,
    list_scans: Annotated[bool, typer.Option("--list", help="List saved scans.")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Detailed text output.")] = False,
    no_color: Annotated[bool, typer.Option("--no-color")] = False,
) -> None:
    """Render a saved scan (or a JSON report file) as text, JSON, Markdown or HTML."""
    _configure_color(no_color)
    if list_scans:
        history_list(project=None, limit=50, fmt=ListFormat.text, no_color=no_color)
        return
    if not ref:
        fail("give a scan ID or a JSON report path (or use --list)", EXIT_USAGE)
    try:
        result = storage.load_result(ref)
    except storage.StorageError as exc:
        fail(str(exc))
    if fmt is ScanFormat.text:
        if output is not None:
            fail("--output needs --format json, markdown, html or sarif", EXIT_USAGE)
        terminal.render_header(out, result, result.project_id)
        terminal.render_result(out, result, verbose=verbose)
        return
    text = RENDERERS[fmt.value](result)
    if output is None:
        sys.stdout.write(text)
    else:
        _write_output(output, text, force)
        err.print(Text.assemble(("Report: ", "bold"), terminal.t(str(output))))


# --------------------------------------------------------------------------- history
history_app = typer.Typer(help="Scan history: list, compare, delete, purge.", no_args_is_help=True)
app.add_typer(history_app, name="history")


def _history_or_fail() -> ScanStore:
    try:
        store = storage.open_history(create=False)
    except storage.StorageError as exc:
        fail(str(exc))
    if store is None:
        fail(f"no scan history yet ({storage.history_db_path()})")
    return store


@history_app.command("list")
def history_list(
    project: Annotated[
        str | None, typer.Option("--project", "-p", help="Only this project ID.")
    ] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, max=500)] = 50,
    fmt: Annotated[ListFormat, typer.Option("--format", "-f")] = ListFormat.text,
    no_color: Annotated[bool, typer.Option("--no-color")] = False,
) -> None:
    """List saved scans, newest first."""
    _configure_color(no_color)
    store = storage.open_history(create=False)
    rows, total = store.list_scans(project_id=project, limit=limit) if store else ([], 0)
    if fmt is ListFormat.json:
        out.print_json(json.dumps({"total": total, "scans": [r.model_dump() for r in rows]}))
        return
    if not rows:
        out.print(f"No saved scans in {storage.history_db_path()}", markup=False)
        return
    table = Table(box=None, pad_edge=False)
    for col in ("Scan ID", "Project", "Finished", "Risk", "Crit", "High", "Med", "Low", "Skipped"):
        table.add_column(col)
    for r in rows:
        table.add_row(
            terminal.t(r.scan_id),
            terminal.t(r.project_id),
            r.finished_at,
            terminal.sev(r.risk_rating),
            *(str(r.counts[k]) for k in ("critical", "high", "medium", "low")),
            str(r.checks_skipped),
        )
    out.print(table)
    if total > len(rows):
        out.print(f"{len(rows)} of {total} shown (--limit)", style="dim", markup=False)


@history_app.command("compare")
def history_compare(
    base: Annotated[str, typer.Argument(help="Earlier scan ID.")],
    head: Annotated[str, typer.Argument(help="Later scan ID.")],
    fmt: Annotated[ListFormat, typer.Option("--format", "-f")] = ListFormat.text,
    fail_on_new: Annotated[
        FailOn,
        typer.Option("--fail-on-new", help="Exit 1 if a NEW result is at or above this severity."),
    ] = FailOn.none,
    no_color: Annotated[bool, typer.Option("--no-color")] = False,
) -> None:
    """Show findings that are new, resolved or unchanged between two scans."""
    _configure_color(no_color)
    try:
        cmp = _history_or_fail().compare(base, head)
    except StoreError as exc:
        fail(str(exc))
    if fmt is ListFormat.json:
        out.print_json(cmp.model_dump_json())
    else:
        out.print(Text.assemble(("Comparing ", "bold"), terminal.t(base), " -> ", terminal.t(head)))
        for label, items, style in (
            ("New", cmp.new, "red"),
            ("Resolved", cmp.resolved, "green"),
            ("Unchanged", cmp.unchanged, "dim"),
        ):
            out.print(Text.assemble((f"{label}: {len(items)}", f"bold {style}")))
            for f in items:
                out.print(
                    Text.assemble(
                        "  ",
                        terminal.sev(f.severity),
                        " ",
                        terminal.t(f.rule_id),
                        " ",
                        terminal.t(f.title),
                        "  ",
                        terminal.t(f.location, "dim"),
                    )
                )
    if fail_on_new is not FailOn.none:
        threshold = Severity(fail_on_new.value)
        if any(Severity(f.severity).rank >= threshold.rank for f in cmp.new):
            raise typer.Exit(EXIT_FINDINGS)


@history_app.command("delete")
def history_delete(scan_id: Annotated[str, typer.Argument(help="Scan ID to delete.")]) -> None:
    """Delete one saved scan."""
    if not _history_or_fail().delete(scan_id):
        fail(f"no saved scan with id {scan_id!r}")
    out.print(f"Deleted scan {scan_id}", markup=False)


@history_app.command("purge")
def history_purge(
    older_than: Annotated[
        int | None,
        typer.Option("--older-than", min=1, help="Days; default: the retention setting."),
    ] = None,
) -> None:
    """Delete saved scans older than the retention period (deleted data is overwritten)."""
    store = _history_or_fail()
    days = older_than if older_than is not None else store.get_settings().retention_days
    if days is None:
        out.print("Retention is set to keep scans forever; pass --older-than DAYS.", markup=False)
        return
    removed = store.purge(retention_days=days)
    out.print(f"Removed {removed} scan(s) older than {days} day(s)", markup=False)


# --------------------------------------------------------------------------- rules
@rules_app.command("list")
def rules_list(
    category: Annotated[
        list[str], typer.Option("--category", "-c", help="Filter by category. Repeatable.")
    ] = [],  # noqa: B006
    fmt: Annotated[ListFormat, typer.Option("--format", "-f")] = ListFormat.text,
    no_color: Annotated[bool, typer.Option("--no-color")] = False,
) -> None:
    """List detection rules."""
    _configure_color(no_color)
    include, _ = _resolve_rules(category, [], [])
    rules = builtin_registry().select(include)
    if fmt is ListFormat.json:
        out.print_json(json.dumps([rule_to_dict(r.meta) for r in rules]))
    elif fmt is ListFormat.markdown:
        sys.stdout.write(render_catalogue(rules))
    else:
        table = Table(box=None, pad_edge=False)
        for col in ("ID", "Kind", "Severity", "Title"):
            table.add_column(col, no_wrap=col != "Title")
        for r in rules:
            m = r.meta
            table.add_row(
                m.id, m.kind.value, terminal.sev(m.default_severity.value), terminal.t(m.title)
            )
        out.print(table)
        out.print(
            f"{len(rules)} rule(s). Details: mcpaudit rules show <ID>", style="dim", markup=False
        )


@rules_app.command("show")
def rules_show(
    rule_id: Annotated[str, typer.Argument(help="Rule ID, e.g. MCP-SEC-003.")],
    fmt: Annotated[ListFormat, typer.Option("--format", "-f")] = ListFormat.text,
    no_color: Annotated[bool, typer.Option("--no-color")] = False,
) -> None:
    """Show a rule's detection logic, limitations, remediation and references."""
    _configure_color(no_color)
    _resolve_rules([], [rule_id], [])
    rule = builtin_registry().get(rule_id.upper())
    if rule is None:  # pragma: no cover - _resolve_rules already exited
        fail(f"unknown rule {rule_id!r}", EXIT_USAGE)
    data = rule_to_dict(rule.meta)
    if fmt is ListFormat.json:
        out.print_json(json.dumps(data))
        return
    if fmt is ListFormat.markdown:
        sys.stdout.write(render_catalogue([rule]))
        return
    m = rule.meta
    out.print(Text.assemble((m.id, "bold"), "  ", terminal.t(m.title, "bold")))
    out.print(
        Text.assemble(
            f"{m.kind.value} · default severity ",
            terminal.sev(m.default_severity.value),
            f" · confidence {m.default_confidence.value} · version {m.version}",
        )
    )
    if m.kind is Kind.INDICATOR:
        out.print(
            "Heuristic indicator: results require manual validation.", style="yellow", markup=False
        )
    for label, key in (("Applies to", "applies_to"), ("Transports", "transports")):
        if data[key]:
            out.print(Text.assemble((f"{label}: ", "dim"), ", ".join(data[key])))  # type: ignore[arg-type]
    for label, value in (
        ("Description", m.description),
        ("Detection logic", m.detection_logic),
        ("Limitations", m.limitations),
        ("Impact", m.impact),
        ("Remediation", m.remediation),
    ):
        out.print()
        out.print(Text(label, style="bold"))
        out.print(Text(value))
    if m.severity_modifiers:
        out.print()
        out.print(Text("Severity modifiers", style="bold"))
        for x in m.severity_modifiers:
            out.print(
                Text.assemble(
                    "  ",
                    (x.id, "bold"),
                    " -> ",
                    terminal.sev(x.severity.value),
                    "  ",
                    terminal.t(x.description, "dim"),
                )
            )
    if m.cwe or m.references:
        out.print()
        out.print(Text.assemble(("CWE: ", "dim"), ", ".join(m.cwe)))
        for r in m.references:
            out.print(Text(f"  {r}", style="dim"))


# --------------------------------------------------------------------------- db
@db_app.command("status")
def db_status(
    db_dir: Annotated[Path | None, typer.Option("--db-dir")] = None,
    require_fresh: Annotated[
        bool, typer.Option("--require-fresh", help="Exit 3 if the database is missing or stale.")
    ] = False,
    fmt: Annotated[ListFormat, typer.Option("--format", "-f")] = ListFormat.text,
) -> None:
    """Show whether vulnerability data is installed and how old it is."""
    directory = db_dir or storage.default_db_dir()
    store = OsvStore(directory)
    snapshot = store.snapshot_at()
    stale = is_stale(snapshot, datetime.now(UTC)) if store.is_available() else True
    info = {
        "directory": str(directory),
        "available": store.is_available(),
        "source": store.source(),
        "snapshot_at": snapshot.isoformat() if snapshot else None,
        "stale": stale,
        "ecosystems": store.ecosystems(),
    }
    if fmt is ListFormat.json:
        out.print_json(json.dumps(info))
    elif not store.is_available():
        out.print(
            Text.assemble(
                ("Not installed", "bold yellow"),
                f" ({directory}). MCP-DEP-001 will be "
                "reported as SKIPPED until data is imported: mcpaudit db import <osv-zip>",
            )
        )
    else:
        out.print(Text.assemble(("Installed", "bold green"), f" at {directory}"))
        out.print(Text.assemble("Source: ", terminal.t(store.source())))
        out.print(
            Text.assemble(
                "Snapshot: ",
                snapshot.isoformat() if snapshot else "unknown",
                (" STALE (older than 7 days)", "bold yellow") if stale else ("", ""),
            )
        )
        for eco, meta in sorted(store.ecosystems().items()):
            out.print(
                f"  {eco}: {meta.get('advisories', '?')} advisories, snapshot {meta.get('snapshot_at', '?')}",
                markup=False,
            )
    if require_fresh and (not store.is_available() or stale):
        raise typer.Exit(EXIT_FAILED)


@db_app.command("import")
def db_import(
    archive: Annotated[
        Path,
        typer.Argument(
            help="Local OSV export: <ECOSYSTEM>/all.zip, a directory of OSV JSON, or one JSON file."
        ),
    ],
    ecosystem: Annotated[
        Ecosystem, typer.Option("--ecosystem", "-e", help="Which ecosystem(s) to index.")
    ] = Ecosystem.all,
    db_dir: Annotated[Path | None, typer.Option("--db-dir")] = None,
    snapshot_date: Annotated[
        str | None,
        typer.Option(
            "--snapshot-date",
            help="ISO-8601 date of the export (default: newest record's `modified`).",
        ),
    ] = None,
) -> None:
    """Import OSV advisories from a local file. No network access."""
    if not archive.exists():
        fail(f"archive not found: {archive}")
    snapshot = None
    if snapshot_date:
        try:
            snapshot = datetime.fromisoformat(snapshot_date)
        except ValueError:
            fail("--snapshot-date must be an ISO-8601 date or datetime", EXIT_USAGE)
        if snapshot.tzinfo is None:
            snapshot = snapshot.replace(tzinfo=UTC)
    _import(archive, ecosystem, db_dir, snapshot, source=f"OSV export imported from {archive.name}")


def _import(
    archive: Path, ecosystem: Ecosystem, db_dir: Path | None, snapshot: datetime | None, source: str
) -> None:
    directory = db_dir or storage.default_db_dir()
    ecos = tuple(ECOSYSTEMS) if ecosystem is Ecosystem.all else (ecosystem.value,)
    try:
        with err.status("indexing advisories", spinner="dots") if err.is_terminal else _null():
            counts = import_records(
                records_from_path(archive),
                directory,
                source=source,
                snapshot_at=snapshot,
                ecosystems=ecos,
            )
    except (VulnDbError, OSError, ValueError) as exc:
        fail(f"import failed: {exc}")
    store = OsvStore(directory)
    out.print(
        Text.assemble(
            ("Imported ", "bold green"),
            ", ".join(f"{e}: {n} advisories" for e, n in counts.items()),
            f" into {directory}",
        )
    )
    snap = store.snapshot_at()
    out.print(f"Snapshot: {snap.isoformat() if snap else 'unknown'}", markup=False)


class _null:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_: object) -> None:
        return None


@db_app.command("download")
def db_download(
    ecosystem: Annotated[Ecosystem, typer.Option("--ecosystem", "-e")] = Ecosystem.all,
    db_dir: Annotated[Path | None, typer.Option("--db-dir")] = None,
    keep_archive: Annotated[
        bool, typer.Option("--keep-archive", help="Keep the downloaded zip next to the database.")
    ] = False,
    use_proxy_env: Annotated[
        bool, typer.Option("--use-proxy-env", help="Honour HTTPS_PROXY and related variables.")
    ] = False,
) -> None:
    """Download OSV exports from the official OSV bucket over HTTPS and import them.

    Source: https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip.
    OSV publishes no checksum or signature for these archives; integrity relies on HTTPS.
    """
    from mcpaudit.vulndb import download  # noqa: PLC0415 - network code loads only for this command

    directory = private_dir_or_fail(db_dir or storage.default_db_dir())
    ecos = tuple(ECOSYSTEMS) if ecosystem is Ecosystem.all else (ecosystem.value,)
    err.print(
        "Integrity note: OSV publishes no checksums or signatures for its exports; "
        "the download relies on HTTPS certificate verification.",
        style="dim",
        markup=False,
    )
    opener = download.default_opener(use_env_proxy=use_proxy_env)
    for eco in ecos:
        url = download.export_url(eco)
        err.print(f"Downloading {url}", markup=False)
        try:
            got = download.download_export(eco, directory, opener=opener)
        except VulnDbError as exc:
            fail(str(exc))
        try:
            _import(got.path, Ecosystem(eco), directory, None, source=f"OSV export {url}")
        finally:
            if not keep_archive:
                got.path.unlink(missing_ok=True)


def private_dir_or_fail(path: Path) -> Path:
    try:
        return storage.private_dir(path)
    except OSError as exc:
        fail(f"cannot create {path} ({exc.strerror or type(exc).__name__})")


# --------------------------------------------------------------------------- explain
@app.command()
def explain(
    ref: Annotated[str, typer.Argument(help="Saved scan ID, or path to a JSON report.")],
    finding: Annotated[
        str | None,
        typer.Option(
            "--finding", help="Explain one finding (ID like MCPA-...). Default: summarise the scan."
        ),
    ] = None,
    include_evidence: Annotated[
        bool,
        typer.Option(
            "--include-evidence",
            help="Also send redacted evidence, names and locations from the scanned files.",
        ),
    ] = False,
    model: Annotated[str, typer.Option("--model", help="Claude model ID.")] = "claude-opus-5-5",
    effort: Annotated[
        str, typer.Option("--effort", help="low, medium, high, xhigh or max.")
    ] = "medium",
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Print exactly what would be sent, and send nothing.")
    ] = False,
    save: Annotated[
        bool, typer.Option("--save/--no-save", help="Store the explanation with the saved scan.")
    ] = True,
    fmt: Annotated[
        ListFormat, typer.Option("--format", "-f", help="text or json")
    ] = ListFormat.text,
    no_color: Annotated[bool, typer.Option("--no-color")] = False,
) -> None:
    """Explain a finding, or summarise a scan, with Claude (optional; sends data to the Anthropic API).

    Advisory only: the explanation never changes findings or severities. By default only rule
    metadata, severities and result kinds are sent; nothing from the scanned files.
    """
    _configure_color(no_color)
    try:
        result = storage.load_result(ref)
    except storage.StorageError as exc:
        fail(str(exc))
    registry = builtin_registry()
    try:
        explainer = Explainer(model=model, effort=effort)
        if finding is not None:
            rule_id = next((f.rule_id for f in result.findings if f.id == finding), None)
            rule_cls = registry.get(rule_id) if rule_id else None
            meta = rule_cls.meta if rule_cls else None
            params = explainer.finding_request(result, finding, meta, include_evidence)
        else:
            metas = {r.meta.id: r.meta for r in registry}
            params = explainer.summary_request(result, metas, include_evidence)
    except AiError as exc:
        fail(str(exc), EXIT_USAGE)
    if dry_run:
        sys.stdout.write(json.dumps(params, indent=2, ensure_ascii=False) + "\n")
        err.print("Dry run: nothing was sent.", style="dim", markup=False)
        return
    sent = "rule metadata, severities and result kinds" + (
        ", plus redacted evidence, names and locations from the scanned files"
        if include_evidence
        else ""
    )
    err.print(
        f"Sending {sent} to the Anthropic API ({model}). Use --dry-run to see the exact request.",
        style="dim",
        markup=False,
    )
    try:
        if finding is not None:
            explanation = explainer.explain_finding(result, finding, meta, include_evidence)
        else:
            explanation = explainer.summarize(result, metas, include_evidence)
    except AiRefusedError as exc:
        fail(str(exc))
    except AiError as exc:
        fail(str(exc))
    if save:
        try:
            store = storage.open_history(create=False)
            if store is not None and store.exists(result.scan_id):
                store.add_explanation(result.scan_id, _explanation_view(explanation))
        except Exception as exc:
            warn(f"explanation not saved ({type(exc).__name__})")
    if fmt is ListFormat.json:
        out.print_json(_explanation_view(explanation).model_dump_json())
        return
    note = " (served by a fallback model)" if explanation.served_by_fallback else ""
    out.print(
        Text(
            f"AI-generated explanation by {explanation.model}{note}. Advisory: it may contain mistakes, "
            "and findings and severities are unchanged.",
            style="bold yellow",
        )
    )
    out.print()
    out.print(Text(explanation.text))


def _explanation_view(e: AiExplanation) -> ExplanationView:
    return ExplanationView(
        kind=e.kind,
        finding_id=e.finding_id,
        requested_model=e.requested_model,
        model=e.model,
        include_evidence=e.include_evidence,
        served_by_fallback=e.served_by_fallback,
        created_at=e.created_at.isoformat(),
        text=e.text,
    )


# --------------------------------------------------------------------------- serve
@app.command()
def serve(
    host: Annotated[
        str, typer.Option("--host", help="Bind address. Non-loopback requires MCPAUDIT_API_TOKEN.")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 8765,
    log_level: Annotated[str, typer.Option("--log-level")] = "info",
) -> None:
    """Run the local HTTP API (needs the `server` extra: pip install 'mcpaudit[server]').

    Configuration comes from environment variables: MCPAUDIT_API_TOKEN, MCPAUDIT_ALLOWED_HOSTS,
    MCPAUDIT_SCAN_ROOTS, MCPAUDIT_DB, MCPAUDIT_OSV_DIR, MCPAUDIT_MAX_CONCURRENT_SCANS.
    """
    try:
        from mcpaudit.api import server  # noqa: PLC0415 - optional dependency
        from mcpaudit.api.config import ConfigError, config_from_env  # noqa: PLC0415
    except ImportError:
        fail("the API needs the optional server dependencies: pip install 'mcpaudit[server]'")
    if log_level not in ("critical", "error", "warning", "info", "debug"):
        fail("--log-level must be critical, error, warning, info or debug", EXIT_USAGE)
    try:
        config = config_from_env(storage.private_dir(storage.data_home()))
        config.check_bind(host)
    except ConfigError as exc:
        fail(str(exc), EXIT_USAGE)
    shown = f"[{host}]" if ":" in host else host
    err.print(
        f"MCPAudit API on http://{shown}:{port}/api/v1 (history: {config.db_path})", markup=False
    )
    if config.token is None:
        err.print("No API token set: only reachable from this machine.", style="dim", markup=False)
    if not config.scan_roots:
        err.print(
            "Server-side directory scans disabled (MCPAUDIT_SCAN_ROOTS unset).",
            style="dim",
            markup=False,
        )
    server.serve(config, host, port, log_level)


# --------------------------------------------------------------------------- entry point
def main() -> None:
    """Console entry point with stable exit codes and no tracebacks for users."""
    try:
        # With standalone_mode=False Click *returns* the exit code of typer.Exit.
        rc = app(standalone_mode=False)
    except typer.Exit as exc:
        sys.exit(exc.exit_code)
    except KeyboardInterrupt:
        err.print("interrupted", style="yellow", markup=False)
        sys.exit(EXIT_INTERRUPTED)
    except Exception as exc:
        # Typer bundles its own Click, so match Click's exception interface by shape.
        if type(exc).__name__ == "Abort":  # Click converts Ctrl-C into Abort
            err.print("interrupted", style="yellow", markup=False)
            sys.exit(EXIT_INTERRUPTED)
        show = getattr(exc, "show", None)
        if callable(show) and isinstance(getattr(exc, "exit_code", None), int):
            show()  # usage errors: Click's own message, e.g. invalid choice
            sys.exit(EXIT_USAGE)
        err.print(
            f"internal error ({type(exc).__name__}); please report it with the command you ran",
            style="bold red",
            markup=False,
        )
        sys.exit(EXIT_FAILED)
    if rc == EXIT_INTERRUPTED:  # Typer's Click returns 130 for Ctrl-C without a message
        err.print("interrupted", style="yellow", markup=False)
    sys.exit(rc if isinstance(rc, int) else EXIT_OK)


if __name__ == "__main__":  # pragma: no cover
    main()
