"""THREAT_MODEL T-01, T-02, T-17: the package source must not contain process
execution, dynamic code evaluation, unsafe deserialisation, or (outside the
live package) network clients. Checked on the AST so comments and strings
do not count."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).parents[2] / "src" / "mcpaudit"
SOURCES = sorted(SRC.rglob("*.py"))

BANNED_IMPORTS = {
    "subprocess",
    "pickle",
    "marshal",
    "shelve",
    "dill",
    "cloudpickle",
    "pty",
    "multiprocessing",
    "ctypes",
    "code",
    "codeop",
}
NETWORK_IMPORTS = {
    "socket",
    "http.client",
    "urllib.request",
    "httpx",
    "httpx2",
    "requests",
    "aiohttp",
    "anthropic",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
}
BANNED_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint"}
BANNED_ATTRS = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "fork"),
    ("os", "forkpty"),
    ("yaml", "load"),
    ("yaml", "unsafe_load"),
    ("yaml", "full_load"),
}
BANNED_ATTR_PREFIXES = {("os", "exec"), ("os", "spawn"), ("os", "posix_spawn")}


def _module_name(path: Path) -> str:
    return ".".join(path.relative_to(SRC.parent).with_suffix("").parts)


def _violations(path: Path, module: str | None = None) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    module = module or _module_name(path)
    # mcpaudit.live (planned), the explicit `db download` command and the opt-in AI module.
    allow_network = (
        module.startswith(("mcpaudit.live", "mcpaudit.ai")) or module == "mcpaudit.vulndb.download"
    )
    found: list[str] = []
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module]
        for name in names:
            root = name.split(".")[0]
            if root in BANNED_IMPORTS or name in BANNED_IMPORTS:
                found.append(f"import {name}")
            if not allow_network and (name in NETWORK_IMPORTS or root in NETWORK_IMPORTS):
                found.append(f"network import {name}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in BANNED_CALLS
        ):
            found.append(f"call {node.func.id}()")
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            pair = (node.value.id, node.attr)
            if pair in BANNED_ATTRS or any(
                pair[0] == mod and pair[1].startswith(prefix)
                for mod, prefix in BANNED_ATTR_PREFIXES
            ):
                found.append(f"{pair[0]}.{pair[1]}")
    return found


def test_sources_found() -> None:
    assert len(SOURCES) >= 15


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(SRC)))
def test_no_banned_constructs(path: Path) -> None:
    assert _violations(path) == []


def test_checker_detects_violations(tmp_path: Path) -> None:
    bad = tmp_path / "probe.py"
    bad.write_text(
        "import subprocess\nimport os\nos.system('x')\nos.execv('a', [])\n"
        "eval('1')\nimport socket\nimport yaml\nyaml.load('a')\n"
    )
    assert set(_violations(bad, "mcpaudit.core.probe")) == {
        "import subprocess",
        "network import socket",
        "os.system",
        "os.execv",
        "call eval()",
        "yaml.load",
    }
    assert "network import socket" not in _violations(bad, "mcpaudit.live.probe")
