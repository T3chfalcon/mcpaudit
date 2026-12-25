"""Private directory creation (regression: `db download` left the data home 0775)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from mcpaudit.core.fsutil import make_private_dirs, tighten_private_dir


def mode(p: Path) -> int:
    return p.stat().st_mode & 0o777


def test_every_created_parent_is_private(tmp_path: Path) -> None:
    target = tmp_path / "a" / "b" / "c"
    make_private_dirs(target)
    for p in (tmp_path / "a", tmp_path / "a" / "b", target):
        assert mode(p) == 0o700, p


def test_existing_parents_are_not_touched(tmp_path: Path) -> None:
    tmp_path.chmod(0o755)
    make_private_dirs(tmp_path / "x")
    assert mode(tmp_path) == 0o755 and mode(tmp_path / "x") == 0o700


def test_tighten_removes_group_and_other_bits(tmp_path: Path) -> None:
    d = tmp_path / "home"
    d.mkdir()
    d.chmod(0o775)
    tighten_private_dir(d)
    assert mode(d) == 0o700


def test_tighten_ignores_missing_paths_and_symlinks(tmp_path: Path) -> None:
    tighten_private_dir(tmp_path / "missing")  # no error
    real = tmp_path / "real"
    real.mkdir()
    real.chmod(0o755)
    link = tmp_path / "link"
    link.symlink_to(real)
    tighten_private_dir(link)
    assert mode(real) == 0o755


@pytest.mark.skipif(os.getuid() == 0, reason="root owns everything")
def test_tighten_ignores_directories_owned_by_someone_else() -> None:
    tighten_private_dir(Path("/usr"))  # would raise PermissionError if it tried to chmod
    assert mode(Path("/usr")) & 0o005
