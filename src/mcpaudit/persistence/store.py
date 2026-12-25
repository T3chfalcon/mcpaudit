"""Scan history store (SQLite through SQLAlchemy 2.x).

* All queries use the ORM/Core with bound parameters; no SQL is built from strings.
* The database file is created 0600 (directory 0700) before SQLite opens it.
* `secure_delete` is on, so purged scans are overwritten on disk.
* Only redacted ScanResult JSON is stored (THREAT_MODEL T-14).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine, create_engine, delete, event, func, or_, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from mcpaudit.core.enums import CheckStatus
from mcpaudit.core.fingerprint import tool_key
from mcpaudit.core.fsutil import make_private_dirs
from mcpaudit.core.models import ScanResult
from mcpaudit.persistence.models import (
    SCHEMA_VERSION,
    AiExplanationRow,
    Base,
    FindingRow,
    MetaRow,
    ScanRow,
    SettingRow,
    ToolSnapshotRow,
)
from mcpaudit.reporting.json_report import load_json_report, render_json


class StoreError(Exception):
    pass


NEWEST_FIRST = (ScanRow.finished_at.desc(), ScanRow.saved_at.desc(), ScanRow.scan_id.desc())


# --------------------------------------------------------------------------- settings
class StoreSettings(BaseModel):
    """User-editable settings kept in the database."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    retention_days: int | None = Field(default=90, ge=1, le=3650)  # None = keep forever
    # Optional AI explanations: off by default; evidence is never sent unless enabled here.
    ai_enabled: bool = False
    ai_include_evidence: bool = False
    ai_model: str = Field(default="claude-opus-5-5", pattern=r"^claude-[a-z0-9][a-z0-9.\-]{1,62}$")
    ai_effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"


# --------------------------------------------------------------------------- views
class ScanSummary(BaseModel):
    scan_id: str
    project_id: str
    source: str
    started_at: str
    finished_at: str
    risk_score: int
    risk_rating: str
    counts: dict[str, int]
    suppressed: int
    checks_skipped: int
    checks_error: int
    files_parsed: int
    compared_with: str | None


class ExplanationView(BaseModel):
    kind: str
    finding_id: str | None
    requested_model: str
    model: str
    include_evidence: bool
    served_by_fallback: bool
    created_at: str
    text: str


class FindingRef(BaseModel):
    finding_id: str
    rule_id: str
    title: str
    severity: str
    kind: str
    confidence: str
    affected: str
    location: str


class Comparison(BaseModel):
    base: str
    head: str
    new: list[FindingRef]
    resolved: list[FindingRef]
    unchanged: list[FindingRef]


class TrendPoint(BaseModel):
    scan_id: str
    project_id: str
    finished_at: str
    risk_score: int
    risk_rating: str


class Overview(BaseModel):
    total_scans: int
    total_projects: int
    findings_all_scans: int
    latest_per_project: list[ScanSummary]
    open_findings_latest: dict[str, int]  # severity -> count across each project's latest scan
    recent: list[ScanSummary]
    trend: list[TrendPoint]


class FindingIndexEntry(BaseModel):
    """One row of the cross-assessment findings index (redacted metadata only)."""

    scan_id: str
    project_id: str
    finished_at: str
    finding_id: str
    rule_id: str
    category: str
    kind: str
    severity: str
    confidence: str
    title: str
    affected_type: str
    affected_name: str
    file: str
    line: int | None
    suppressed: bool


class FindingQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    scope: Literal["latest", "all"] = "latest"
    severity: list[str] = Field(default_factory=list)
    kind: list[str] = Field(default_factory=list)
    confidence: list[str] = Field(default_factory=list)
    category: list[str] = Field(default_factory=list)  # validated by the API: [A-Z]{2,6}
    rule_id: str | None = None
    project_id: str | None = None
    scan_id: str | None = None
    include_suppressed: bool = False
    sort: Literal["severity", "newest", "rule"] = "severity"
    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0)


class FindingIndexPage(BaseModel):
    total: int
    limit: int
    offset: int
    scope: str
    findings: list[FindingIndexEntry]


def _secure_file(path: Path) -> None:
    make_private_dirs(path.parent)
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)


class ScanStore:
    def __init__(self, path: Path | str | None) -> None:
        """`path` None or ":memory:" creates an in-memory database (tests)."""
        if path is None or str(path) == ":memory:":
            self.engine: Engine = create_engine(
                "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
            )
            self.path: Path | None = None
        else:
            self.path = Path(path).expanduser()
            _secure_file(self.path)
            self.engine = create_engine(
                f"sqlite:///{self.path}", connect_args={"check_same_thread": False, "timeout": 30}
            )
        event.listen(self.engine, "connect", _pragmas)
        self._session = sessionmaker(self.engine, expire_on_commit=False)
        self._migrate()

    # ------------------------------------------------------------------ plumbing
    @contextmanager
    def session(self) -> Iterator[Session]:
        with self._session() as s, s.begin():
            yield s

    def _migrate(self) -> None:
        Base.metadata.create_all(self.engine)
        with self.session() as s:
            row = s.get(MetaRow, "schema_version")
            if row is None:
                s.add(MetaRow(key="schema_version", value=str(SCHEMA_VERSION)))
            elif not row.value.isdigit() or int(row.value) > SCHEMA_VERSION:
                raise StoreError(
                    f"database schema {row.value!r} is newer than this MCPAudit supports "
                    f"({SCHEMA_VERSION}); upgrade MCPAudit"
                )

    def close(self) -> None:
        self.engine.dispose()

    # ------------------------------------------------------------------ write
    def save(self, result: ScanResult, source: str) -> None:
        stored = render_json(result)  # redacted + swept, same as the JSON report
        counts = result.summary.counts
        with self.session() as s:
            existing = s.get(ScanRow, result.scan_id)
            if existing is not None:
                s.delete(existing)
                s.flush()
            row = ScanRow(
                scan_id=result.scan_id,
                project_id=result.project_id,
                source=source,
                started_at=_iso(result.started_at),
                finished_at=_iso(result.finished_at),
                saved_at=datetime.now(UTC).isoformat(timespec="microseconds"),
                mode=result.mode.value,
                scanner_version=result.scanner_version,
                ruleset_version=result.ruleset_version,
                risk_score=result.summary.risk_score,
                risk_rating=result.summary.risk_rating,
                critical=counts.critical,
                high=counts.high,
                medium=counts.medium,
                low=counts.low,
                info=counts.info,
                suppressed=result.summary.suppressed,
                checks_skipped=sum(1 for c in result.checks if c.status is CheckStatus.SKIPPED),
                checks_error=sum(1 for c in result.checks if c.status is CheckStatus.ERROR),
                files_parsed=result.inventory.files_parsed,
                compared_with=result.compared_with,
                result_json=stored,
            )
            row.findings = [
                FindingRow(
                    finding_id=f.id,
                    rule_id=f.rule_id,
                    kind=f.kind.value,
                    severity=f.severity.value,
                    severity_rank=f.severity.rank,
                    confidence=f.confidence.value,
                    title=f.title[:300],
                    affected_type=f.affected.type.value,
                    affected_name=f.affected.name[:300],
                    file=f.location.file[:1000],
                    line=f.location.line,
                    suppressed=f.suppressed is not None,
                )
                for f in result.findings
            ]
            row.tools = [
                ToolSnapshotRow(server=t.server, tool=t.tool, sha256=t.sha256)
                for t in result.inventory.tool_fingerprints
            ]
            s.add(row)

    def delete(self, scan_id: str) -> bool:
        with self.session() as s:
            row = s.get(ScanRow, scan_id)
            if row is None:
                return False
            s.delete(row)
            return True

    def purge(self, now: datetime | None = None, retention_days: int | None = None) -> int:
        days = retention_days if retention_days is not None else self.get_settings().retention_days
        if days is None:
            return 0
        cutoff = _iso((now or datetime.now(UTC)) - timedelta(days=days))
        with self.session() as s:
            ids = list(s.scalars(select(ScanRow.scan_id).where(ScanRow.finished_at < cutoff)))
            if ids:
                s.execute(delete(FindingRow).where(FindingRow.scan_id.in_(ids)))
                s.execute(delete(ToolSnapshotRow).where(ToolSnapshotRow.scan_id.in_(ids)))
                s.execute(delete(AiExplanationRow).where(AiExplanationRow.scan_id.in_(ids)))
                s.execute(delete(ScanRow).where(ScanRow.scan_id.in_(ids)))
        return len(ids)

    # ------------------------------------------------------------------ read
    def get(self, scan_id: str) -> ScanResult | None:
        with self.session() as s:
            row = s.get(ScanRow, scan_id)
            text = row.result_json if row is not None else None
        if text is None:
            return None
        try:
            return load_json_report(text)
        except ValueError:
            raise StoreError(f"stored scan {scan_id} is not readable by this version") from None

    def summary(self, scan_id: str) -> ScanSummary | None:
        with self.session() as s:
            row = s.get(ScanRow, scan_id)
            return _summary(row) if row is not None else None

    def exists(self, scan_id: str) -> bool:
        with self.session() as s:
            return s.get(ScanRow, scan_id) is not None

    def list_scans(
        self, project_id: str | None = None, limit: int = 50, offset: int = 0
    ) -> tuple[list[ScanSummary], int]:
        limit = max(1, min(limit, 500))
        offset = max(0, offset)
        with self.session() as s:
            query = select(ScanRow)
            count_q = select(func.count()).select_from(ScanRow)
            if project_id is not None:
                query = query.where(ScanRow.project_id == project_id)
                count_q = count_q.where(ScanRow.project_id == project_id)
            total = int(s.scalar(count_q) or 0)
            rows = s.scalars(query.order_by(*NEWEST_FIRST).limit(limit).offset(offset)).all()
            return [_summary(r) for r in rows], total

    def find(self, q: FindingQuery) -> FindingIndexPage:
        """Findings across stored scans: by default only each project's latest scan."""
        with self.session() as s:
            query = select(FindingRow, ScanRow.project_id, ScanRow.finished_at).join(
                ScanRow, FindingRow.scan_id == ScanRow.scan_id
            )
            if q.scope == "latest" and q.scan_id is None:
                ranked = select(
                    ScanRow.scan_id,
                    func.row_number()
                    .over(partition_by=ScanRow.project_id, order_by=NEWEST_FIRST)
                    .label("rank"),
                ).subquery()
                query = query.join(ranked, ranked.c.scan_id == ScanRow.scan_id).where(
                    ranked.c.rank == 1
                )
            if q.severity:
                query = query.where(FindingRow.severity.in_(q.severity))
            if q.kind:
                query = query.where(FindingRow.kind.in_(q.kind))
            if q.confidence:
                query = query.where(FindingRow.confidence.in_(q.confidence))
            if q.category:
                query = query.where(
                    or_(*(FindingRow.rule_id.like(f"MCP-{c.upper()}-%") for c in q.category))
                )
            if q.rule_id:
                query = query.where(FindingRow.rule_id == q.rule_id.upper())
            if q.project_id is not None:
                query = query.where(ScanRow.project_id == q.project_id)
            if q.scan_id is not None:
                query = query.where(ScanRow.scan_id == q.scan_id)
            if not q.include_suppressed:
                query = query.where(FindingRow.suppressed.is_(False))
            total = int(s.scalar(select(func.count()).select_from(query.subquery())) or 0)
            rank_desc = FindingRow.severity_rank.desc()
            orders: dict[str, list[Any]] = {
                "severity": [rank_desc, *NEWEST_FIRST, FindingRow.rule_id],
                "newest": [*NEWEST_FIRST, rank_desc, FindingRow.rule_id],
                "rule": [FindingRow.rule_id, rank_desc, *NEWEST_FIRST],
            }
            order = orders[q.sort]
            rows = s.execute(
                query.order_by(*order, FindingRow.pk).limit(q.limit).offset(q.offset)
            ).all()
            return FindingIndexPage(
                total=total,
                limit=q.limit,
                offset=q.offset,
                scope="scan" if q.scan_id else q.scope,
                findings=[
                    FindingIndexEntry(
                        scan_id=f.scan_id,
                        project_id=project,
                        finished_at=finished,
                        finding_id=f.finding_id,
                        rule_id=f.rule_id,
                        category=_category(f.rule_id),
                        kind=f.kind,
                        severity=f.severity,
                        confidence=f.confidence,
                        title=f.title,
                        affected_type=f.affected_type,
                        affected_name=f.affected_name,
                        file=f.file,
                        line=f.line,
                        suppressed=f.suppressed,
                    )
                    for f, project, finished in rows
                ],
            )

    def latest_tool_hashes(
        self, project_id: str, before_scan: str | None = None
    ) -> tuple[str, dict[str, str]] | None:
        """Tool hashes of the most recent scan of `project_id` that recorded any tools."""
        with self.session() as s:
            query = (
                select(ScanRow.scan_id)
                .join(ToolSnapshotRow, ToolSnapshotRow.scan_id == ScanRow.scan_id)
                .where(ScanRow.project_id == project_id)
                .order_by(*NEWEST_FIRST)
                .limit(1)
            )
            if before_scan is not None:
                query = query.where(ScanRow.scan_id != before_scan)
            scan_id = s.scalar(query)
            if scan_id is None:
                return None
            snaps = s.scalars(
                select(ToolSnapshotRow).where(ToolSnapshotRow.scan_id == scan_id)
            ).all()
            return scan_id, {tool_key(t.server, t.tool): t.sha256 for t in snaps}

    def compare(self, base: str, head: str) -> Comparison:
        with self.session() as s:
            for sid in (base, head):
                if s.get(ScanRow, sid) is None:
                    raise StoreError(f"no scan with id {sid!r}")
            b = {
                r.finding_id: _ref(r)
                for r in s.scalars(
                    select(FindingRow).where(
                        FindingRow.scan_id == base, FindingRow.suppressed.is_(False)
                    )
                )
            }
            h = {
                r.finding_id: _ref(r)
                for r in s.scalars(
                    select(FindingRow).where(
                        FindingRow.scan_id == head, FindingRow.suppressed.is_(False)
                    )
                )
            }

        def order(items: list[FindingRef]) -> list[FindingRef]:
            rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            return sorted(items, key=lambda f: (-rank.get(f.severity, 0), f.rule_id, f.finding_id))

        return Comparison(
            base=base,
            head=head,
            new=order([h[k] for k in h.keys() - b.keys()]),
            resolved=order([b[k] for k in b.keys() - h.keys()]),
            unchanged=order([h[k] for k in h.keys() & b.keys()]),
        )

    def overview(self, recent: int = 10, trend: int = 100) -> Overview:
        with self.session() as s:
            total_scans = int(s.scalar(select(func.count()).select_from(ScanRow)) or 0)
            projects = int(s.scalar(select(func.count(func.distinct(ScanRow.project_id)))) or 0)
            findings_all = int(s.scalar(select(func.count()).select_from(FindingRow)) or 0)
            ranked = select(
                ScanRow.scan_id,
                func.row_number()
                .over(partition_by=ScanRow.project_id, order_by=NEWEST_FIRST)
                .label("rank"),
            ).subquery()
            latest_rows = s.scalars(
                select(ScanRow)
                .join(ranked, ScanRow.scan_id == ranked.c.scan_id)
                .where(ranked.c.rank == 1)
                .order_by(*NEWEST_FIRST)
            ).all()
            latest = [_summary(r) for r in latest_rows]
            open_counts = {
                k: sum(x.counts[k] for x in latest)
                for k in ("critical", "high", "medium", "low", "info")
            }
            recent_rows = s.scalars(select(ScanRow).order_by(*NEWEST_FIRST).limit(recent)).all()
            trend_rows = s.scalars(select(ScanRow).order_by(*NEWEST_FIRST).limit(trend)).all()
        return Overview(
            total_scans=total_scans,
            total_projects=projects,
            findings_all_scans=findings_all,
            latest_per_project=latest,
            open_findings_latest=open_counts,
            recent=[_summary(r) for r in recent_rows],
            trend=[
                TrendPoint(
                    scan_id=r.scan_id,
                    project_id=r.project_id,
                    finished_at=r.finished_at,
                    risk_score=r.risk_score,
                    risk_rating=r.risk_rating,
                )
                for r in reversed(trend_rows)
            ],
        )

    # ------------------------------------------------------------------ AI explanations
    def add_explanation(self, scan_id: str, view: ExplanationView) -> None:
        with self.session() as s:
            if s.get(ScanRow, scan_id) is None:
                raise StoreError(f"no scan with id {scan_id!r}")
            s.add(AiExplanationRow(scan_id=scan_id, **view.model_dump()))

    def explanations(self, scan_id: str, finding_id: str | None = None) -> list[ExplanationView]:
        with self.session() as s:
            query = select(AiExplanationRow).where(AiExplanationRow.scan_id == scan_id)
            if finding_id is not None:
                query = query.where(AiExplanationRow.finding_id == finding_id)
            rows = s.scalars(query.order_by(AiExplanationRow.pk.desc())).all()
            return [
                ExplanationView(
                    kind=r.kind,
                    finding_id=r.finding_id,
                    requested_model=r.requested_model,
                    model=r.model,
                    include_evidence=r.include_evidence,
                    served_by_fallback=r.served_by_fallback,
                    created_at=r.created_at,
                    text=r.text,
                )
                for r in rows
            ]

    # ------------------------------------------------------------------ settings
    def get_settings(self) -> StoreSettings:
        with self.session() as s:
            row = s.get(SettingRow, "settings")
            raw = row.value_json if row is not None else None
        if raw is None:
            return StoreSettings()
        try:
            return StoreSettings.model_validate(json.loads(raw))
        except ValueError:
            return StoreSettings()

    def update_settings(self, changes: dict[str, Any]) -> StoreSettings:
        merged = {**self.get_settings().model_dump(), **changes}
        new = StoreSettings.model_validate(merged)  # raises ValidationError (inputs hidden)
        with self.session() as s:
            s.merge(SettingRow(key="settings", value_json=new.model_dump_json()))
        return new


def _pragmas(dbapi_connection: Any, _record: Any) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA secure_delete=ON")
    # WAL + NORMAL: far fewer fsyncs per scan. The newest history write may be lost on
    # power failure (never corruption). SQLite gives -wal/-shm files the DB file's mode.
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute(f"PRAGMA synchronous={_synchronous()}")  # value from a fixed allow-list
    cursor.execute("PRAGMA busy_timeout=10000")
    cursor.close()


SYNCHRONOUS_MODES = ("FULL", "NORMAL", "OFF")


def _synchronous() -> str:
    """MCPAUDIT_DB_SYNCHRONOUS: FULL | NORMAL (default) | OFF. OFF trades durability for speed
    (the test suite uses it). Anything else falls back to NORMAL."""
    value = os.environ.get("MCPAUDIT_DB_SYNCHRONOUS", "NORMAL").strip().upper()
    return value if value in SYNCHRONOUS_MODES else "NORMAL"


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _category(rule_id: str) -> str:
    """MCP-CFG-001 -> CFG."""
    parts = rule_id.split("-")
    return parts[1] if len(parts) >= 3 else ""


def _summary(r: ScanRow) -> ScanSummary:
    return ScanSummary(
        scan_id=r.scan_id,
        project_id=r.project_id,
        source=r.source,
        started_at=r.started_at,
        finished_at=r.finished_at,
        risk_score=r.risk_score,
        risk_rating=r.risk_rating,
        counts={
            "critical": r.critical,
            "high": r.high,
            "medium": r.medium,
            "low": r.low,
            "info": r.info,
        },
        suppressed=r.suppressed,
        checks_skipped=r.checks_skipped,
        checks_error=r.checks_error,
        files_parsed=r.files_parsed,
        compared_with=r.compared_with,
    )


def _ref(r: FindingRow) -> FindingRef:
    location = f"{r.file}:{r.line}" if r.line else r.file
    return FindingRef(
        finding_id=r.finding_id,
        rule_id=r.rule_id,
        title=r.title,
        severity=r.severity,
        kind=r.kind,
        confidence=r.confidence,
        affected=f"{r.affected_type}: {r.affected_name}",
        location=location,
    )
