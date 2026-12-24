"""Offline OSV vulnerability store (DECISIONS D-06, THREAT_MODEL T-12).

Layout of a store directory:
  meta.json          {"format": 1, "source": ..., "snapshot_at": ISO-8601, "ecosystems": {...}}
  <ecosystem>.json   {"<normalised package name>": [compact advisory, ...]}

Importing reads OSV records from local files or a local OSV export zip.
Zip member names are never used as paths, member count and sizes are
capped, and everything is parsed with the stdlib json module. This module
never touches the network; downloading an export is a separate, explicit
operator action.
"""

from __future__ import annotations

import contextlib
import json
import os
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name

from mcpaudit.core.enums import Severity
from mcpaudit.core.rule import Advisory
from mcpaudit.vulndb.cvss import LABELS, base_score, severity_from_score
from mcpaudit.vulndb.versions import VersionError, is_affected

STORE_FORMAT = 1
ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI"}  # MCPAudit name -> OSV ecosystem name
MAX_ZIP_MEMBERS = 1_000_000
MAX_MEMBER_BYTES = 5 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024 * 1024
MAX_STORE_FILE_BYTES = 2 * 1024 * 1024 * 1024
STALE_AFTER_DAYS = 7


class VulnDbError(Exception):
    pass


def normalise_name(ecosystem: str, name: str) -> str:
    return canonicalize_name(name) if ecosystem == "pypi" else name.strip().lower()


def advisory_severity(record: Mapping[str, Any]) -> tuple[Severity | None, float | None]:
    """Deterministic mapping: CVSS v3 base score, else GHSA/database label, else None."""
    best: float | None = None
    for entry in record.get("severity") or []:
        if isinstance(entry, dict) and isinstance(entry.get("score"), str):
            score = base_score(entry["score"])
            if score is not None and (best is None or score > best):
                best = score
    if best is not None:
        return severity_from_score(best), best
    for holder in [record, *[a for a in record.get("affected") or [] if isinstance(a, dict)]]:
        ds = holder.get("database_specific")
        if isinstance(ds, dict) and isinstance(ds.get("severity"), str):
            label = LABELS.get(ds["severity"].upper())
            if label is not None:
                return label, None
    return None, None


def compact(record: Mapping[str, Any], osv_ecosystem: str) -> list[tuple[str, dict[str, Any]]]:
    """Reduce an OSV record to what matching needs. Returns [(package name, advisory)]."""
    rid = record.get("id")
    if not isinstance(rid, str) or record.get("withdrawn"):
        return []
    severity, score = advisory_severity(record)
    refs = [r.get("url") for r in record.get("references") or [] if isinstance(r, dict)]
    out: list[tuple[str, dict[str, Any]]] = []
    for aff in record.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package")
        if not isinstance(pkg, dict) or pkg.get("ecosystem") != osv_ecosystem:
            continue
        name = pkg.get("name")
        if not isinstance(name, str):
            continue
        fixed = sorted(
            {
                ev["fixed"]
                for r in aff.get("ranges") or []
                if isinstance(r, dict)
                for ev in r.get("events") or []
                if isinstance(ev, dict) and isinstance(ev.get("fixed"), str)
            }
        )
        out.append(
            (
                name,
                {
                    "id": rid,
                    "summary": str(record.get("summary") or record.get("details") or "")[:300],
                    "aliases": [a for a in record.get("aliases") or [] if isinstance(a, str)][:10],
                    "severity": severity.value if severity else None,
                    "score": score,
                    "references": [u for u in refs if isinstance(u, str)][:5],
                    "fixed": fixed[:10],
                    "ranges": aff.get("ranges") or [],
                    "versions": [v for v in aff.get("versions") or [] if isinstance(v, str)][:5000],
                },
            )
        )
    return out


def build_store(
    records: Iterable[Mapping[str, Any]],
    ecosystem: str,
    out_dir: str | Path,
    *,
    source: str,
    snapshot_at: datetime,
) -> int:
    """Write one ecosystem's advisories into a store directory. Returns advisory count."""
    if ecosystem not in ECOSYSTEMS:
        raise VulnDbError(f"unsupported ecosystem {ecosystem!r}")
    index: dict[str, list[dict[str, Any]]] = {}
    count = 0
    for record in records:
        for name, adv in compact(record, ECOSYSTEMS[ecosystem]):
            index.setdefault(normalise_name(ecosystem, name), []).append(adv)
            count += 1
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    _write_json(out / f"{ecosystem}.json", index)
    meta_path = out / "meta.json"
    meta: dict[str, Any] = {"format": STORE_FORMAT, "ecosystems": {}}
    if meta_path.exists():
        with contextlib.suppress(ValueError):
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["format"] = STORE_FORMAT
    meta["source"] = source
    meta.setdefault("ecosystems", {})[ecosystem] = {
        "advisories": count,
        "snapshot_at": snapshot_at.astimezone(UTC).isoformat(),
    }
    snapshots = [datetime.fromisoformat(e["snapshot_at"]) for e in meta["ecosystems"].values()]
    meta["snapshot_at"] = min(snapshots).isoformat()  # the oldest part bounds freshness
    _write_json(meta_path, meta)
    return count


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, separators=(",", ":"), sort_keys=True)
    tmp.replace(path)


def records_from_zip(path: str | Path) -> Iterable[dict[str, Any]]:
    """Yield OSV records from a local OSV export zip, with bomb protection."""
    total = 0
    with zipfile.ZipFile(path) as zf:
        members = zf.infolist()
        if len(members) > MAX_ZIP_MEMBERS:
            raise VulnDbError("zip has too many members")
        for info in members:
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                continue
            total += info.file_size
            if total > MAX_TOTAL_BYTES:
                raise VulnDbError("zip expands beyond the size limit")
            with zf.open(info) as fh:
                data = fh.read(MAX_MEMBER_BYTES + 1)
            if len(data) > MAX_MEMBER_BYTES:  # header lied about the size
                continue
            try:
                record = json.loads(data)
            except ValueError:
                continue
            if isinstance(record, dict):
                yield record


class OsvStore:
    """Read-only access to a store directory. Implements core.rule.VulnDbReader."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self._meta: dict[str, Any] | None = None
        self._index: dict[str, dict[str, list[dict[str, Any]]]] = {}
        try:
            meta = json.loads((self.directory / "meta.json").read_text(encoding="utf-8"))
            if isinstance(meta, dict) and meta.get("format") == STORE_FORMAT:
                self._meta = meta
        except (OSError, ValueError):
            self._meta = None

    def is_available(self) -> bool:
        return self._meta is not None

    def source(self) -> str:
        return str(self._meta.get("source", "OSV")) if self._meta else "unavailable"

    def snapshot_at(self) -> datetime | None:
        if not self._meta or not isinstance(self._meta.get("snapshot_at"), str):
            return None
        try:
            return datetime.fromisoformat(self._meta["snapshot_at"])
        except ValueError:
            return None

    def _load(self, ecosystem: str) -> dict[str, list[dict[str, Any]]]:
        if ecosystem not in self._index:
            path = self.directory / f"{ecosystem}.json"
            data: Any = {}
            try:
                if path.stat().st_size <= MAX_STORE_FILE_BYTES:
                    data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {}
            self._index[ecosystem] = data if isinstance(data, dict) else {}
        return self._index[ecosystem]

    def query(self, ecosystem: str, name: str, version: str) -> Sequence[Advisory]:
        if ecosystem not in ECOSYSTEMS or not self.is_available():
            return []
        hits: list[Advisory] = []
        for adv in self._load(ecosystem).get(normalise_name(ecosystem, name), []):
            try:
                affected = is_affected(ecosystem, version, adv)
            except VersionError:
                continue
            if affected:
                sev = adv.get("severity")
                hits.append(
                    Advisory(
                        id=adv["id"],
                        summary=adv.get("summary", ""),
                        severity=Severity(sev) if sev else None,
                        aliases=tuple(adv.get("aliases", ())),
                        references=tuple(adv.get("references", ())),
                        fixed_versions=tuple(adv.get("fixed", ())),
                    )
                )
        return sorted(hits, key=lambda a: a.id)


def is_stale(snapshot: datetime | None, now: datetime) -> bool:
    if snapshot is None:
        return True
    return (now - snapshot).days >= STALE_AFTER_DAYS
