from __future__ import annotations

import os
from pathlib import Path

import pytest

from mcpaudit.core.limits import Limits
from mcpaudit.ingest.discovery import discover, is_candidate, read_regular_file


def codes(result) -> list[str]:  # type: ignore[no-untyped-def]
    return [d.code for d in result.diagnostics]


def test_finds_candidates_and_skips_excluded_dirs(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    write(".mcp.json", "{}")
    write(".vscode/mcp.json", "{}")
    write("requirements-dev.txt", "x")
    write("requirements/base.txt", "x")
    write("README.md", "x")
    write("node_modules/pkg/package.json", "{}")
    write(".git/config.json", "{}")
    result = discover(tmp_path, Limits())
    rels = [f.rel_path for f in result.files]
    assert rels == [
        ".mcp.json",
        ".vscode/mcp.json",
        "requirements-dev.txt",
        "requirements/base.txt",
    ]
    assert result.examined == 4


def test_hidden_tool_caches_are_skipped_but_scannable_as_root(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    # Regression: .import_linter_cache JSON tripped MCP-SEC-005 when scanning a project.
    write(".mcp.json", "{}")
    for cache in (".import_linter_cache", ".hypothesis", ".some_tool_cache", ".Other-Cache"):
        write(f"{cache}/data.json", "{}")
    write("not_hidden_cache/settings.json", "{}")
    rels = [f.rel_path for f in discover(tmp_path, Limits()).files]
    assert rels == [".mcp.json", "not_hidden_cache/settings.json"]
    root = discover(tmp_path / ".some_tool_cache", Limits())
    assert [f.rel_path for f in root.files] == ["data.json"]


def test_output_order_is_deterministic(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    for name in ["b.json", "a.json", "c/z.json", "c/a.json"]:
        write(name, "{}")
    first = [f.rel_path for f in discover(tmp_path, Limits()).files]
    assert first == [f.rel_path for f in discover(tmp_path, Limits()).files]
    assert first == ["a.json", "b.json", "c/a.json", "c/z.json"]


def test_symlinks_are_not_followed(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / "secret.json").write_text("{}")
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.json").symlink_to(outside / "secret.json")
    (root / "linkdir").symlink_to(outside, target_is_directory=True)
    result = discover(root, Limits())
    assert result.files == []
    assert "skip.symlink" in codes(result)


def test_explicit_root_symlink_is_allowed(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    real = write("real.json", '{"a": 1}')
    link = tmp_path / "alias.json"
    link.symlink_to(real)
    result = discover(link, Limits())
    assert [f.rel_path for f in result.files] == ["real.json"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_fifo_is_skipped_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert discover(tmp_path, Limits()).files == []  # never opened during the walk
    direct = discover(fifo, Limits())  # explicitly named FIFO
    assert direct.files == []
    assert "skip.not_regular_file" in codes(direct)
    with pytest.raises(
        Exception, match="not a regular file"
    ) as info:  # opened directly: refused after fstat, no blocking
        read_regular_file(fifo, 1024, follow_final_symlink=True)
    assert getattr(info.value, "code", "") == "skip.not_regular_file"


def test_file_size_limit(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    write("big.json", "x" * 2048)
    write("ok.json", "{}")
    result = discover(tmp_path, Limits(max_file_bytes=1024))
    assert [f.rel_path for f in result.files] == ["ok.json"]
    assert "limit.file_size" in codes(result)


def test_file_count_limit(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    for i in range(5):
        write(f"f{i}.json", "{}")
    result = discover(tmp_path, Limits(max_files=3))
    assert len(result.files) == 3
    assert "limit.file_count" in codes(result)


def test_total_bytes_limit(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    for i in range(5):
        write(f"f{i}.json", "x" * 100)
    result = discover(tmp_path, Limits(max_total_bytes=250))
    assert "limit.total_bytes" in codes(result)
    assert len(result.files) == 3


def test_directory_depth_limit(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    write("a/b/c/deep.json", "{}")
    write("a/shallow.json", "{}")
    result = discover(tmp_path, Limits(max_dir_depth=2))
    assert [f.rel_path for f in result.files] == ["a/shallow.json"]
    assert "limit.dir_depth" in codes(result)


def test_missing_root(tmp_path: Path) -> None:
    result = discover(tmp_path / "nope", Limits())
    assert codes(result) == ["io.root_missing"]


def test_exclude_globs(tmp_path: Path, write) -> None:  # type: ignore[no-untyped-def]
    write("keep.json", "{}")
    write("tests/fixtures/skip.json", "{}")
    result = discover(tmp_path, Limits(), exclude_globs=["tests/*"])
    assert [f.rel_path for f in result.files] == ["keep.json"]


@pytest.mark.parametrize(
    ("name", "parent", "expected"),
    [
        ("mcp.json", "", True),
        ("x.JSONC", "", True),
        ("config.toml", "", True),
        ("requirements.txt", "", True),
        ("base.txt", "requirements", True),
        ("notes.txt", "", False),
        ("script.sh", "", False),
        (".env", "", False),
    ],
)
def test_candidate_filter(name: str, parent: str, expected: bool) -> None:
    assert is_candidate(name, parent) is expected
