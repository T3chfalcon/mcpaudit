"""Filesystem helpers shared by the CLI, persistence and vulnerability-database layers."""

from __future__ import annotations

import os
import stat
from pathlib import Path

PRIVATE_DIR_MODE = 0o700


def make_private_dirs(path: Path) -> Path:
    """Create ``path`` and any missing parents with mode 0700.

    ``Path.mkdir(parents=True, mode=...)`` applies the mode to the last component only;
    parents get the umask default (typically 0755/0775). Directories that already exist are
    left untouched here; see :func:`tighten_private_dir` for MCPAudit's own data home.
    """
    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for directory in reversed(missing):
        directory.mkdir(mode=PRIVATE_DIR_MODE, exist_ok=True)
    return path


def tighten_private_dir(path: Path) -> None:
    """Remove group/other access from a directory MCPAudit owns (its data home), for
    installations created before parents were made private. Never follows symlinks and
    only touches directories owned by the current user."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):  # lstat: a symlink is never a directory here
        return
    if st.st_uid == os.getuid() and st.st_mode & 0o077:
        path.chmod(stat.S_IMODE(st.st_mode) & 0o700)
