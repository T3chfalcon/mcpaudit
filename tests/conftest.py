"""Test-wide guards.

Every test runs with process execution and outbound network connections
disabled (THREAT_MODEL T-01, T-17). If any code path tries either, the
test fails.
"""

from __future__ import annotations

import os
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcpaudit.core.clock import FixedClock

FIXTURES = Path(__file__).parent / "fixtures"


class ForbiddenOperation(AssertionError):
    pass


def _forbid(name: str):  # type: ignore[no-untyped-def]
    def blocked(*_args: object, **_kwargs: object) -> None:
        raise ForbiddenOperation(f"{name} called during a test: scanners must not do this")

    return blocked


@pytest.fixture(autouse=True)
def _no_exec_no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "Popen", _forbid("subprocess.Popen"))
    monkeypatch.setattr(os, "system", _forbid("os.system"))
    monkeypatch.setattr(os, "popen", _forbid("os.popen"))
    for name in (
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "spawnv",
        "spawnve",
        "spawnl",
        "spawnle",
        "posix_spawn",
        "posix_spawnp",
        "fork",
    ):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, _forbid(f"os.{name}"))
    monkeypatch.setattr(socket.socket, "connect", _forbid("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", _forbid("socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", _forbid("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", _forbid("socket.getaddrinfo"))
    # Throwaway test databases do not need durable writes (fsync is slow on busy disks).
    monkeypatch.setenv("MCPAUDIT_DB_SYNCHRONOUS", "OFF")


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(datetime(2026, 12, 1, 12, 0, tzinfo=UTC))


@pytest.fixture
def write(tmp_path: Path):  # type: ignore[no-untyped-def]
    def _write(rel: str, content: str | bytes) -> Path:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    return _write
