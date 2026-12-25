"""Local data directory for the CLI: scan history database and OSV store.

Location: $MCPAUDIT_HOME, else $XDG_DATA_HOME/mcpaudit, else ~/.local/share/mcpaudit.
Directories are created 0700 and files 0600. The history database
(`mcpaudit.db`) holds the same redacted JSON the `json` report format produces;
nothing unredacted is stored. The API server uses the same database by default.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from mcpaudit.core.fsutil import make_private_dirs, tighten_private_dir
from mcpaudit.core.models import ScanResult
from mcpaudit.core.textsafe import safe_snippet
from mcpaudit.ingest.discovery import read_regular_file
from mcpaudit.persistence import ScanStore, StoreError
from mcpaudit.reporting.json_report import MAX_REPORT_BYTES, load_json_report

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
    """Create ``path`` (and missing parents) with mode 0700. MCPAudit's own data home, and
    directories inside it, are also tightened if an earlier version left them group- or
    world-accessible."""
    make_private_dirs(path)
    home = data_home()
    for directory in (home, path):
        if directory == home or home in directory.parents:
            tighten_private_dir(directory)
    return path


def default_db_dir() -> Path:
    return data_home() / "osv"


def history_db_path() -> Path:
    override = os.environ.get("MCPAUDIT_DB")
    return Path(override).expanduser() if override else data_home() / "mcpaudit.db"


def open_history(create: bool = True) -> ScanStore | None:
    """Open the history DB. With create=False, return None when it does not exist yet."""
    path = history_db_path()
    if not create and not path.exists():
        return None
    try:
        if path.parent == data_home():
            private_dir(path.parent)
        return ScanStore(path)
    except (StoreError, OSError) as exc:
        raise StorageError(f"cannot open scan history {path}: {exc}") from None


def project_name(target: Path, explicit: str | None) -> str:
    """The project ID the engine will assign (used to look up earlier scans)."""
    if explicit:
        return safe_snippet(explicit, 200)
    try:
        name = target.resolve().name
    except OSError:
        name = target.name
    return safe_snippet(name or "root", 200)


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


def load_result(ref: str) -> ScanResult:
    """Load by scan ID (from the history DB) or by path to a JSON report file."""
    candidate = Path(ref)
    if candidate.is_file() or not valid_scan_id(ref):
        try:
            data = read_regular_file(candidate, MAX_REPORT_BYTES, follow_final_symlink=True)
        except Exception:
            raise StorageError(f"cannot read {ref!r}") from None
        try:
            return load_json_report(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise StorageError(str(exc) if isinstance(exc, ValueError) else "not UTF-8") from None
    store = open_history(create=False)
    result = store.get(ref) if store is not None else None
    if result is None:
        raise StorageError(f"no saved scan with id {ref!r} (see `mcpaudit history list`)")
    return result
