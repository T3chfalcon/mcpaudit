"""Local data directory for the CLI: saved scan results and the OSV store.

Location: $MCPAUDIT_HOME, else $XDG_DATA_HOME/mcpaudit, else ~/.local/share/mcpaudit.
Directories are created 0700 and files 0600. Saved results are the same
redacted JSON the `json` report format produces; nothing unredacted is stored.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from mcpaudit.core.models import ScanResult
from mcpaudit.ingest.discovery import read_regular_file
from mcpaudit.reporting.json_report import MAX_REPORT_BYTES, load_json_report, render_json

SCAN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


class StorageError(Exception):
    pass


def data_home(environ: dict[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    if env.get("MCPAUDIT_HOME"):
        return Path(env["MCPAUDIT_HOME"]).expanduser()
    xdg = env.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "share"
    return base / "mcpaudit"


def private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def default_db_dir() -> Path:
    return data_home() / "osv"


def scans_dir() -> Path:
    return data_home() / "scans"


def valid_scan_id(scan_id: str) -> bool:
    return bool(SCAN_ID.match(scan_id)) and ".." not in scan_id


def write_private(path: Path, text: str, *, overwrite: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise StorageError(f"{path} already exists (use --force to overwrite)") from None
    except OSError as exc:
        raise StorageError(f"cannot write {path} ({exc.strerror or type(exc).__name__})") from None
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def save_result(result: ScanResult) -> Path:
    if not valid_scan_id(result.scan_id):
        raise StorageError("scan id is not safe to use as a file name")
    directory = private_dir(scans_dir())
    path = directory / f"{result.scan_id}.json"
    write_private(path, render_json(result), overwrite=True)
    return path


def load_result(ref: str) -> ScanResult:
    """Load by scan id (from the data directory) or by path to a JSON report."""
    candidate = Path(ref)
    if valid_scan_id(ref) and not candidate.exists():
        candidate = scans_dir() / f"{ref}.json"
        if not candidate.exists():
            raise StorageError(f"no saved scan with id {ref!r} (see `mcpaudit report --list`)")
    try:
        data = read_regular_file(candidate, MAX_REPORT_BYTES, follow_final_symlink=True)
    except Exception:
        raise StorageError(f"cannot read {ref!r}") from None
    try:
        return load_json_report(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise StorageError(str(exc) if isinstance(exc, ValueError) else "not UTF-8") from None


@dataclass(frozen=True)
class SavedScan:
    scan_id: str
    project_id: str
    started_at: datetime
    risk_rating: str
    findings: int


def list_saved(limit: int = 50) -> list[SavedScan]:
    directory = scans_dir()
    if not directory.is_dir():
        return []
    files = sorted(directory.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    out = []
    for path in files[:limit]:
        try:
            r = load_result(str(path))
        except StorageError:
            continue
        out.append(
            SavedScan(r.scan_id, r.project_id, r.started_at, r.summary.risk_rating, len(r.findings))
        )
    return out
