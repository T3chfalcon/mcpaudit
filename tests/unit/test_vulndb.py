from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from mcpaudit.core.enums import Severity
from mcpaudit.vulndb.cvss import base_score, severity_from_score
from mcpaudit.vulndb.store import (
    OsvStore,
    VulnDbError,
    advisory_severity,
    build_store,
    is_stale,
    records_from_zip,
)
from mcpaudit.vulndb.versions import SemVer, VersionError, is_affected

FIX = Path(__file__).parents[1] / "fixtures" / "osv"


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 2.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_v3_reference_scores(vector: str, score: float) -> None:
    assert base_score(vector) == score


@pytest.mark.parametrize("vector", ["CVSS:4.0/AV:N/AC:L", "garbage", "CVSS:3.1/AV:X/AC:L", ""])
def test_cvss_rejects_unsupported(vector: str) -> None:
    assert base_score(vector) is None


def test_severity_bands() -> None:
    assert severity_from_score(9.0) is Severity.CRITICAL
    assert severity_from_score(8.9) is Severity.HIGH
    assert severity_from_score(4.0) is Severity.MEDIUM
    assert severity_from_score(0.1) is Severity.LOW
    assert severity_from_score(0.0) is None


def test_advisory_severity_precedence() -> None:
    both = {
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "database_specific": {"severity": "LOW"},
    }
    assert advisory_severity(both) == (Severity.CRITICAL, 9.8)
    assert advisory_severity({"database_specific": {"severity": "MODERATE"}}) == (
        Severity.MEDIUM,
        None,
    )
    assert advisory_severity({}) == (None, None)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("1.0.0-alpha", "1.0.0-alpha.1"),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta"),
        ("1.0.0-beta.2", "1.0.0-beta.11"),
        ("1.0.0-rc.1", "1.0.0"),
        ("1.9.9", "1.10.0"),
        ("v1.2.3", "1.2.4"),
    ],
)
def test_semver_ordering(a: str, b: str) -> None:
    assert SemVer(a) < SemVer(b)


def test_semver_rejects_ranges() -> None:
    for bad in ("^1.2.3", "1.2", "latest", "1.2.3.4"):
        with pytest.raises(VersionError):
            SemVer(bad)


RANGE = {
    "ranges": [
        {
            "type": "SEMVER",
            "events": [
                {"introduced": "1.0.0"},
                {"fixed": "1.4.0"},
                {"introduced": "2.0.0"},
                {"last_affected": "2.1.0"},
            ],
        }
    ]
}


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("0.9.0", False),
        ("1.0.0", True),
        ("1.3.9", True),
        ("1.4.0", False),
        ("1.9.0", False),
        ("2.0.0", True),
        ("2.1.0", True),
        ("2.1.1", False),
    ],
)
def test_osv_range_evaluation(version: str, affected: bool) -> None:
    assert is_affected("npm", version, RANGE) is affected


def test_osv_pypi_ecosystem_ordering() -> None:
    rng = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}
    assert is_affected("pypi", "1.10", rng)
    assert is_affected("pypi", "2.0rc1", rng)
    assert not is_affected("pypi", "2.0", rng)
    assert not is_affected("pypi", "2.0.post1", rng)


def _store(tmp_path: Path, snapshot: datetime) -> OsvStore:
    records = [json.loads(p.read_text()) for p in sorted(FIX.glob("*.json"))]
    for eco in ("npm", "pypi"):
        build_store(records, eco, tmp_path, source="fixture", snapshot_at=snapshot)
    return OsvStore(tmp_path)


def test_store_query_and_withdrawn(tmp_path: Path) -> None:
    store = _store(tmp_path, datetime(2026, 11, 1, tzinfo=UTC))
    hits = store.query("npm", "left-pad-mcp", "1.1.0")
    assert [h.id for h in hits] == ["MCPA-TEST-0001"]  # 0004 is withdrawn
    assert hits[0].severity is Severity.CRITICAL
    assert hits[0].fixed_versions == ("1.2.0",)
    assert store.query("pypi", "MCP_demo", "1.0")[0].id == "MCPA-TEST-0002"  # name normalised
    assert store.query("npm", "left-pad-mcp", "not-a-version") == []
    assert store.query("cargo", "x", "1.0.0") == []
    assert (tmp_path / "npm.json").stat().st_mode & 0o077 == 0


def test_store_staleness(tmp_path: Path) -> None:
    snap = datetime(2026, 11, 1, tzinfo=UTC)
    store = _store(tmp_path, snap)
    assert store.snapshot_at() == snap
    assert not is_stale(snap, snap + timedelta(days=6))
    assert is_stale(snap, snap + timedelta(days=7))
    assert is_stale(None, snap)


def test_missing_or_corrupt_store(tmp_path: Path) -> None:
    assert not OsvStore(tmp_path / "none").is_available()
    (tmp_path / "meta.json").write_text("{not json")
    assert not OsvStore(tmp_path).is_available()


def _zip(members: dict[str, bytes]) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    buf.seek(0)
    return buf


def test_zip_import_ignores_names_and_bad_members(tmp_path: Path) -> None:
    good = (FIX / "MCPA-TEST-0001.json").read_bytes()
    path = tmp_path / "all.zip"
    path.write_bytes(
        _zip(
            {
                "../../evil.json": good,
                "notjson.json": b"{",
                "readme.txt": b"x",
                "list.json": b"[1, 2]",
            }
        ).getvalue()
    )
    records = list(records_from_zip(path))
    assert [r["id"] for r in records] == ["MCPA-TEST-0001"]
    assert not (tmp_path.parent / "evil.json").exists()


def test_zip_member_count_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from mcpaudit.vulndb import store as store_mod

    monkeypatch.setattr(store_mod, "MAX_ZIP_MEMBERS", 2)
    path = tmp_path / "many.zip"
    path.write_bytes(_zip({f"{i}.json": b"{}" for i in range(3)}).getvalue())
    with pytest.raises(VulnDbError):
        list(records_from_zip(path))


def test_zip_oversized_member_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from mcpaudit.vulndb import store as store_mod

    monkeypatch.setattr(store_mod, "MAX_MEMBER_BYTES", 10)
    path = tmp_path / "big.zip"
    path.write_bytes(_zip({"a.json": b'{"id": "' + b"x" * 100 + b'"}'}).getvalue())
    assert list(records_from_zip(path)) == []
