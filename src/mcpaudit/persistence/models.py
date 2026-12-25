"""SQLAlchemy ORM schema (ARCHITECTURE.md section 11).

Only redacted data is stored: the full result is the same JSON the `json` report
format produces, plus indexed columns for listing, filtering and comparison.
Timestamps are ISO-8601 UTC strings (lexicographically sortable).
"""

from __future__ import annotations

from sqlalchemy import Boolean, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

SCHEMA_VERSION = 1


class Base(DeclarativeBase):
    pass


class MetaRow(Base):
    __tablename__ = "meta"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(256))


class ScanRow(Base):
    __tablename__ = "scans"
    scan_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(200), index=True)
    source: Mapped[str] = mapped_column(String(32))  # cli | api-upload | api-directory
    started_at: Mapped[str] = mapped_column(String(40))
    finished_at: Mapped[str] = mapped_column(String(40), index=True)
    # Microsecond save time: orders scans that finished within the same second.
    saved_at: Mapped[str] = mapped_column(String(40), index=True)
    mode: Mapped[str] = mapped_column(String(16))
    scanner_version: Mapped[str] = mapped_column(String(32))
    ruleset_version: Mapped[str] = mapped_column(String(64))
    risk_score: Mapped[int] = mapped_column(Integer)
    risk_rating: Mapped[str] = mapped_column(String(16))
    critical: Mapped[int] = mapped_column(Integer)
    high: Mapped[int] = mapped_column(Integer)
    medium: Mapped[int] = mapped_column(Integer)
    low: Mapped[int] = mapped_column(Integer)
    info: Mapped[int] = mapped_column(Integer)
    suppressed: Mapped[int] = mapped_column(Integer)
    checks_skipped: Mapped[int] = mapped_column(Integer)
    checks_error: Mapped[int] = mapped_column(Integer)
    files_parsed: Mapped[int] = mapped_column(Integer)
    compared_with: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result_json: Mapped[str] = mapped_column(Text)

    findings: Mapped[list[FindingRow]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    tools: Mapped[list[ToolSnapshotRow]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    explanations: Mapped[list[AiExplanationRow]] = relationship(
        cascade="all, delete-orphan", passive_deletes=True
    )


class FindingRow(Base):
    __tablename__ = "findings"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.scan_id", ondelete="CASCADE"), index=True
    )
    finding_id: Mapped[str] = mapped_column(String(32))
    rule_id: Mapped[str] = mapped_column(String(16), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    severity_rank: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(300))
    affected_type: Mapped[str] = mapped_column(String(16))
    affected_name: Mapped[str] = mapped_column(String(300))
    file: Mapped[str] = mapped_column(String(1000))
    line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    suppressed: Mapped[bool] = mapped_column(Boolean)

    scan: Mapped[ScanRow] = relationship(back_populates="findings")
    __table_args__ = (Index("ix_findings_scan_finding", "scan_id", "finding_id"),)


class ToolSnapshotRow(Base):
    __tablename__ = "tool_snapshots"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.scan_id", ondelete="CASCADE"), index=True
    )
    server: Mapped[str] = mapped_column(String(200))
    tool: Mapped[str] = mapped_column(String(200))
    sha256: Mapped[str] = mapped_column(String(64))

    scan: Mapped[ScanRow] = relationship(back_populates="tools")


class AiExplanationRow(Base):
    """Advisory AI text. Kept apart from findings: it never changes results."""

    __tablename__ = "ai_explanations"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.scan_id", ondelete="CASCADE"), index=True
    )
    finding_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kind: Mapped[str] = mapped_column(String(16))  # finding | summary
    requested_model: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(64))
    include_evidence: Mapped[bool] = mapped_column(Boolean)
    served_by_fallback: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[str] = mapped_column(String(40))
    text: Mapped[str] = mapped_column(Text)


class SettingRow(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value_json: Mapped[str] = mapped_column(Text)
