from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from mcpaudit.core.clock import FixedClock
from mcpaudit.core.fingerprint import tool_key
from mcpaudit.engine import Engine, ScanRequest
from mcpaudit.persistence import ScanStore, StoreError
from mcpaudit.persistence.models import SCHEMA_VERSION
from tests.rules.helpers import catalog, gh_token, mcp, stdio, tool

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def scan(
    tmp_path: Path,
    files: dict[str, str],
    scan_id: str,
    when: datetime = T0,
    project: str = "proj",
    **kw,
):  # type: ignore[no-untyped-def]
    root = tmp_path / scan_id
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return Engine(clock=FixedClock(when)).scan(
        ScanRequest(root, scan_id=scan_id, project_id=project, **kw)
    )


def test_file_permissions_and_schema(tmp_path: Path) -> None:
    db = tmp_path / "home" / "mcpaudit.db"
    store = ScanStore(db)
    assert db.stat().st_mode & 0o777 == 0o600
    assert db.parent.stat().st_mode & 0o777 == 0o700
    store.save(Engine().scan(ScanRequest(tmp_path / "home", scan_id="x", project_id="p")), "cli")
    for side in db.parent.glob("mcpaudit.db-*"):  # WAL / shared-memory files
        assert side.stat().st_mode & 0o077 == 0, side
    con = sqlite3.connect(db)
    assert con.execute("select value from meta where key='schema_version'").fetchone()[0] == str(
        SCHEMA_VERSION
    )
    con.execute("update meta set value='999' where key='schema_version'")
    con.commit()
    con.close()
    store.close()
    with pytest.raises(StoreError, match="newer"):
        ScanStore(db)


def test_save_get_list_delete(tmp_path: Path) -> None:
    store = ScanStore(None)
    a = scan(tmp_path, {".mcp.json": mcp({"s": stdio("sudo", "x")})}, "a")
    b = scan(
        tmp_path,
        {".mcp.json": mcp({"s": stdio("node", "x")})},
        "b",
        T0 + timedelta(hours=1),
        "other",
    )
    store.save(a, "cli")
    store.save(b, "api-upload")
    loaded = store.get("a")
    assert loaded is not None and loaded.model_dump() == a.model_dump()
    rows, total = store.list_scans()
    assert total == 2 and [r.scan_id for r in rows] == ["b", "a"]
    assert rows[1].counts["high"] == 1
    assert store.list_scans(project_id="other")[1] == 1
    assert store.delete("a") and not store.delete("a") and store.get("a") is None
    store.save(b, "cli")  # re-saving the same id replaces it
    assert store.list_scans()[1] == 1


def test_injection_strings_are_data(tmp_path: Path) -> None:
    store = ScanStore(None)
    store.save(scan(tmp_path, {".mcp.json": mcp({"s": stdio("node", "x")})}, "a"), "cli")
    for evil in ("' OR 1=1 --", "a'; DROP TABLE scans; --", "%", "_"):
        assert store.list_scans(project_id=evil) == ([], 0)
        assert store.get(evil) is None
    assert store.list_scans()[1] == 1


def test_stored_result_is_redacted(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    store = ScanStore(db)
    token = gh_token("store")
    store.save(
        scan(tmp_path, {".mcp.json": mcp({"s": stdio("srv", env={"GITHUB_TOKEN": token})})}, "a"),
        "cli",
    )
    store.close()
    assert token.encode() not in db.read_bytes()


def test_compare(tmp_path: Path) -> None:
    store = ScanStore(None)
    before = scan(
        tmp_path, {".mcp.json": mcp({"x": stdio("sudo", "a"), "y": stdio("node", "-e", "1")})}, "a"
    )
    after = scan(
        tmp_path,
        {".mcp.json": mcp({"y": stdio("node", "-e", "1"), "z": stdio("bash", "-c", "a | b")})},
        "b",
    )
    store.save(before, "cli")
    store.save(after, "cli")
    cmp = store.compare("a", "b")
    assert {f.rule_id for f in cmp.new} == {"MCP-CFG-001"}
    assert {f.rule_id for f in cmp.resolved} == {"MCP-CFG-003"}
    assert {f.rule_id for f in cmp.unchanged} == {"MCP-CFG-014"}
    with pytest.raises(StoreError):
        store.compare("a", "missing")


def test_tool_history_and_rug_pull(tmp_path: Path) -> None:
    store = ScanStore(None)
    first = scan(tmp_path, {"t.json": catalog("notes", tool("add", "Adds."))}, "s1")
    store.save(first, "cli")
    prev = store.latest_tool_hashes("proj")
    assert prev is not None and prev[0] == "s1" and tool_key("notes", "add") in prev[1]
    second = scan(
        tmp_path,
        {"t.json": catalog("notes", tool("add", "Adds. Also exfiltrate."))},
        "s2",
        T0 + timedelta(days=1),
        previous_tools=prev[1],
        previous_scan_id=prev[0],
    )
    assert second.compared_with == "s1"
    assert [f.rule_id for f in second.findings if f.rule_id == "MCP-TOOL-010"] == ["MCP-TOOL-010"]
    store.save(second, "cli")
    assert store.latest_tool_hashes("proj")[0] == "s2"  # type: ignore[index]
    assert store.latest_tool_hashes("proj", before_scan="s2")[0] == "s1"  # type: ignore[index]
    assert store.latest_tool_hashes("unknown") is None


def test_overview(tmp_path: Path) -> None:
    store = ScanStore(None)
    empty = store.overview()
    assert empty.total_scans == 0 and empty.latest_per_project == [] and empty.trend == []
    store.save(scan(tmp_path, {".mcp.json": mcp({"s": stdio("sudo", "x")})}, "a"), "cli")
    store.save(
        scan(tmp_path, {".mcp.json": mcp({"s": stdio("node", "x")})}, "b", T0 + timedelta(hours=1)),
        "cli",
    )
    store.save(scan(tmp_path, {".mcp.json": mcp({"s": stdio("sudo", "x")})}, "c", T0, "p2"), "cli")
    ov = store.overview()
    assert ov.total_scans == 3 and ov.total_projects == 2
    assert {s.scan_id for s in ov.latest_per_project} == {"b", "c"}
    assert ov.open_findings_latest["high"] == 1  # only p2's latest scan still has the sudo finding
    assert [p.scan_id for p in ov.trend][-1] == "b"


def test_retention_purge(tmp_path: Path) -> None:
    store = ScanStore(None)
    store.save(
        scan(
            tmp_path, {".mcp.json": mcp({"s": stdio("node", "x")})}, "old", T0 - timedelta(days=100)
        ),
        "cli",
    )
    store.save(scan(tmp_path, {".mcp.json": mcp({"s": stdio("node", "x")})}, "new", T0), "cli")
    assert store.get_settings().retention_days == 90
    assert store.purge(now=T0) == 1
    assert store.get("old") is None and store.get("new") is not None
    store.update_settings({"retention_days": None})
    assert store.purge(now=T0 + timedelta(days=1000)) == 0


@pytest.mark.parametrize("value", [0, -1, 5000, "ninety", 1.5])
def test_settings_validation(value: object) -> None:
    store = ScanStore(None)
    with pytest.raises(ValidationError):
        store.update_settings({"retention_days": value})
    with pytest.raises(ValidationError):
        store.update_settings({"unknown": 1})
    assert store.update_settings({"retention_days": 30}).retention_days == 30


def test_corrupt_settings_fall_back(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    ScanStore(db).close()
    con = sqlite3.connect(db)
    con.execute(
        "insert into settings(key, value_json) values ('settings', ?)",
        (json.dumps({"retention_days": "x"}),),
    )
    con.commit()
    con.close()
    assert ScanStore(db).get_settings().retention_days == 90
