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
from mcpaudit.core.fsutil import make_private_dirs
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
    return import_records(
        records, out_dir, source=source, snapshot_at=snapshot_at, ecosystems=(ecosystem,)
    )[ecosystem]


def import_records(
    records: Iterable[Mapping[str, Any]],
    out_dir: str | Path,
    *,
    source: str,
    snapshot_at: datetime | None = None,
    ecosystems: Iterable[str] = tuple(ECOSYSTEMS),
) -> dict[str, int]:
    """Index records for several ecosystems in one pass and update the store.

    When `snapshot_at` is not given, the newest `modified` timestamp among the records
    is used: the data cannot be fresher than its newest record. Ecosystems with no
    records in the input are left untouched in the store.
    """
    wanted = [e for e in ecosystems if e in ECOSYSTEMS]
    index: dict[str, dict[str, list[dict[str, Any]]]] = {e: {} for e in wanted}
    counts = dict.fromkeys(wanted, 0)
    newest: datetime | None = None
    for record in records:
        modified = record.get("modified")
        if isinstance(modified, str):
            with contextlib.suppress(ValueError):
                ts = datetime.fromisoformat(modified.replace("Z", "+00:00"))
                if ts.tzinfo is not None and (newest is None or ts > newest):
                    newest = ts
        for eco in wanted:
            for name, adv in compact(record, ECOSYSTEMS[eco]):
                index[eco].setdefault(normalise_name(eco, name), []).append(adv)
                counts[eco] += 1
    snapshot = snapshot_at or newest
    if snapshot is None:
        raise VulnDbError("cannot determine snapshot date: records carry no `modified` timestamps")
    out = Path(out_dir)
    make_private_dirs(out)
    meta_path = out / "meta.json"
    meta: dict[str, Any] = {"format": STORE_FORMAT, "ecosystems": {}}
    if meta_path.exists():
        with contextlib.suppress(ValueError):
            loaded = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and loaded.get("format") == STORE_FORMAT:
                meta = loaded
    written = {}
    for eco in wanted:
        if counts[eco] == 0 and snapshot_at is None:
            continue  # nothing for this ecosystem in the input
        _write_json(out / f"{eco}.json", index[eco])
        meta.setdefault("ecosystems", {})[eco] = {
            "advisories": counts[eco],
            "snapshot_at": snapshot.astimezone(UTC).isoformat(),
        }
        written[eco] = counts[eco]
    if not meta.get("ecosystems"):
        raise VulnDbError("no npm or PyPI advisories found in the input")
    meta["format"] = STORE_FORMAT
    meta["source"] = source
    snapshots = [datetime.fromisoformat(e["snapshot_at"]) for e in meta["ecosystems"].values()]
    meta["snapshot_at"] = min(snapshots).isoformat()  # the oldest part bounds freshness
    _write_json(meta_path, meta)
    return {e: written.get(e, 0) for e in wanted}


MAX_DIR_FILES = 2_000_000


def records_from_path(path: str | Path) -> Iterable[dict[str, Any]]:
    """Records from a local OSV zip, a directory of OSV JSON files, or one JSON file."""
    p = Path(path)
    if p.is_dir():
        return _records_from_dir(p)
    if zipfile.is_zipfile(p):
        return records_from_zip(p)
    if p.suffix.lower() == ".json" and p.is_file():
        return _records_from_dir_files([p])
    raise VulnDbError(
        "archive must be an OSV .zip export, a directory of OSV JSON files, or a .json file"
    )


def _records_from_dir(directory: Path) -> Iterable[dict[str, Any]]:
    files = []
    for n, f in enumerate(sorted(directory.rglob("*.json"))):
        if n >= MAX_DIR_FILES:
            raise VulnDbError("directory contains too many files")
        if f.is_file() and not f.is_symlink():
            files.append(f)
    return _records_from_dir_files(files)


def _records_from_dir_files(files: Iterable[Path]) -> Iterable[dict[str, Any]]:
    for f in files:
        try:
            if f.stat().st_size > MAX_MEMBER_BYTES:
                continue
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            yield data
        elif isinstance(data, list):
            yield from (r for r in data if isinstance(r, dict))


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

    def ecosystems(self) -> dict[str, dict[str, Any]]:
        """Per-ecosystem advisory counts and snapshot dates from the store metadata."""
        eco = (self._meta or {}).get("ecosystems")
        return (
            {k: v for k, v in eco.items() if isinstance(v, dict)} if isinstance(eco, dict) else {}
        )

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
