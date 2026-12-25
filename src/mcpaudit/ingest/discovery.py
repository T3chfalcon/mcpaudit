"""Safe file discovery (FR-IN-05/06, THREAT_MODEL T-03, T-05).

* Only regular files are read (no FIFOs, devices, sockets).
* Symlinks inside the scan root are never followed. The root itself is
  operator-supplied and may be a symlink.
* Files are opened with O_NOFOLLOW | O_NONBLOCK and re-checked with fstat, so
  a file swapped for a FIFO or symlink between listing and opening is refused.
* Reads are bounded: at most max_file_bytes + 1 bytes are read.
"""

from __future__ import annotations

import fnmatch
import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from mcpaudit.core.limits import Limits
from mcpaudit.core.models import Diagnostic

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".import_linter_cache",
        ".hypothesis",
        "site-packages",
        ".next",
        ".cache",
        "coverage",
        "htmlcov",
        ".idea",
    }
)
# Hidden tool caches (".foo_cache", ".bar-cache") hold generated data, never client
# configuration, and their contents trip secret heuristics. A cache directory passed as the
# scan root itself is still scanned.
_CACHE_DIR_SUFFIXES = ("_cache", "-cache")


def is_excluded_dir(name: str, excluded: frozenset[str]) -> bool:
    return name in excluded or (name.startswith(".") and name.lower().endswith(_CACHE_DIR_SUFFIXES))


CANDIDATE_SUFFIXES = (".json", ".jsonc", ".toml")
MAX_DIAGNOSTICS = 500


@dataclass(frozen=True, slots=True)
class SourceFile:
    rel_path: str  # POSIX-style, relative to the scan root (or the bare name for a file root)
    data: bytes
    origin: str = "file"


@dataclass
class DiscoveryResult:
    root_name: str
    files: list[SourceFile] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    examined: int = 0
    total_bytes: int = 0

    def diag(self, code: str, file: str | None, message: str) -> None:
        if len(self.diagnostics) < MAX_DIAGNOSTICS:
            self.diagnostics.append(Diagnostic(code=code, file=file, message=message))
        elif len(self.diagnostics) == MAX_DIAGNOSTICS:
            self.diagnostics.append(
                Diagnostic(code="scan.diagnostics_truncated", message="further diagnostics omitted")
            )


def is_candidate(name: str, parent_name: str = "") -> bool:
    lower = name.lower()
    if lower.endswith(CANDIDATE_SUFFIXES):
        return True
    return lower.endswith(".txt") and (
        lower.startswith("requirements") or parent_name == "requirements"
    )


class _ReadRefused(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def read_regular_file(
    path: str | Path, max_bytes: int, *, follow_final_symlink: bool = False
) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    if not follow_final_symlink:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _ReadRefused("io.open_failed", f"cannot open file ({type(exc).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _ReadRefused("skip.not_regular_file", "not a regular file")
        if st.st_size > max_bytes:
            raise _ReadRefused(
                "limit.file_size", f"file is {st.st_size} bytes, limit is {max_bytes}"
            )
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:  # file grew after fstat
            raise _ReadRefused("limit.file_size", f"file exceeds limit of {max_bytes} bytes")
        return data
    finally:
        os.close(fd)


def discover(
    root: str | Path,
    limits: Limits,
    *,
    excluded_dirs: Iterable[str] = DEFAULT_EXCLUDED_DIRS,
    exclude_globs: Iterable[str] = (),
) -> DiscoveryResult:
    root_path = Path(root)
    excluded = frozenset(excluded_dirs)
    globs = tuple(exclude_globs)
    try:
        resolved = root_path.resolve(strict=True)
    except (OSError, RuntimeError):
        result = DiscoveryResult(root_name=root_path.name or str(root_path))
        result.diag("io.root_missing", None, "scan target does not exist or is not accessible")
        return result
    result = DiscoveryResult(root_name=resolved.name or "root")

    if resolved.is_file():
        result.examined = 1
        _read_into(result, resolved, resolved.name, limits, follow_final_symlink=True)
        return result
    if not resolved.is_dir():
        result.diag(
            "skip.not_regular_file", resolved.name, "scan target is not a file or directory"
        )
        return result

    _walk(result, resolved, limits, excluded, globs)
    result.files.sort(key=lambda f: f.rel_path)
    return result


def _walk(
    result: DiscoveryResult,
    resolved: Path,
    limits: Limits,
    excluded: frozenset[str],
    globs: tuple[str, ...],
) -> None:
    stack: list[tuple[Path, str, int]] = [(resolved, "", 0)]
    while stack:
        directory, rel_dir, depth = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            result.diag(
                "io.list_failed", rel_dir or ".", f"cannot list directory ({type(exc).__name__})"
            )
            continue
        subdirs: list[tuple[Path, str, int]] = []
        for entry in entries:
            rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
            if any(fnmatch.fnmatch(rel, g) for g in globs):
                continue
            if entry.is_symlink():
                if is_candidate(entry.name, Path(rel_dir).name):
                    result.diag("skip.symlink", rel, "symbolic link not followed")
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if is_excluded_dir(entry.name, excluded):
                    continue
                if depth + 1 > limits.max_dir_depth:
                    result.diag(
                        "limit.dir_depth", rel, f"directory deeper than {limits.max_dir_depth}"
                    )
                    continue
                subdirs.append((Path(entry.path), rel, depth + 1))
            elif is_file and is_candidate(entry.name, Path(rel_dir).name):
                if result.examined >= limits.max_files:
                    result.diag("limit.file_count", None, f"stopped after {limits.max_files} files")
                    return
                result.examined += 1
                _read_into(result, Path(entry.path), rel, limits)
                if result.total_bytes > limits.max_total_bytes:
                    result.diag(
                        "limit.total_bytes",
                        None,
                        f"stopped after reading {limits.max_total_bytes} bytes",
                    )
                    return
        stack.extend(reversed(subdirs))


def _read_into(
    result: DiscoveryResult,
    path: Path,
    rel: str,
    limits: Limits,
    *,
    follow_final_symlink: bool = False,
) -> None:
    try:
        data = read_regular_file(
            path, limits.max_file_bytes, follow_final_symlink=follow_final_symlink
        )
    except _ReadRefused as refused:
        result.diag(refused.code, rel, refused.message)
        return
    result.total_bytes += len(data)
    result.files.append(SourceFile(rel_path=rel, data=data))
