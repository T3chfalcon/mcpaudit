"""MCP client configuration adapter.

Recognises client formats by structure (RESEARCH.md section 6):
  mcpServers map    Claude Desktop, Claude Code (.mcp.json), Cursor, Windsurf, Cline, generic
  servers map       VS Code .vscode/mcp.json
  mcp.servers map   VS Code settings.json
  projects.*.mcpServers   Claude Code user config (~/.claude.json)
  [mcp_servers.*]   OpenAI Codex CLI config.toml
Values are classified, never executed or expanded.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from mcpaudit.core.artifacts import (
    ClientConfig,
    ConfigValue,
    Document,
    ServerDefinition,
    escape_pointer,
)
from mcpaudit.core.enums import Transport
from mcpaudit.core.models import Diagnostic

_SERVER_KEYS = frozenset(
    {"command", "args", "url", "serverUrl", "httpUrl", "type", "transport", "env"}
)
_URL_KEYS = ("url", "serverUrl", "httpUrl")
_TYPE_MAP = {
    "stdio": Transport.STDIO,
    "local": Transport.STDIO,
    "http": Transport.STREAMABLE_HTTP,
    "streamable-http": Transport.STREAMABLE_HTTP,
    "streamable_http": Transport.STREAMABLE_HTTP,
    "streamablehttp": Transport.STREAMABLE_HTTP,
    "sse": Transport.SSE,
}


def _scalar(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str | int | float):
        return str(value)
    return None


def _looks_like_server_map(value: Any) -> bool:
    if not isinstance(value, dict) or not value:
        return False
    entries = [v for v in value.values() if isinstance(v, dict)]
    return bool(entries) and all(_SERVER_KEYS & v.keys() for v in entries)


def _server_maps(
    doc: Document, forced: str | None = None
) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
    """Yield (pointer, client_format, server_map)."""
    root = doc.root
    if not isinstance(root, dict):
        return
    name = doc.path.rsplit("/", 1)[-1].lower()
    path = doc.path.lower()
    if doc.format == "toml":
        servers = root.get("mcp_servers")
        if isinstance(servers, dict):
            yield "/mcp_servers", "codex", servers
        return
    if isinstance(root.get("mcpServers"), dict):
        fmt = forced or _guess_format(name, path, root["mcpServers"])
        yield "/mcpServers", fmt, root["mcpServers"]
    if _looks_like_server_map(root.get("servers")):
        yield "/servers", "vscode", root["servers"]
    mcp = root.get("mcp")
    if isinstance(mcp, dict) and _looks_like_server_map(mcp.get("servers")):
        yield "/mcp/servers", "vscode_settings", mcp["servers"]
    projects = root.get("projects")
    if isinstance(projects, dict):
        for project, cfg in projects.items():
            if isinstance(cfg, dict) and isinstance(cfg.get("mcpServers"), dict):
                ptr = f"/projects/{escape_pointer(str(project))}/mcpServers"
                yield ptr, "claude_code_user", cfg["mcpServers"]


def _guess_format(name: str, path: str, servers: Mapping[str, Any]) -> str:
    entries = [v for v in servers.values() if isinstance(v, dict)]
    if name == "claude_desktop_config.json":
        return "claude_desktop"
    if name == ".mcp.json":
        return "mcp_json"  # project file shared by Claude Code and VS Code Copilot
    if name == "mcp-config.json" and ".copilot" in path:
        return "copilot"
    if name == ".claude.json":
        return "claude_code_user"
    if path.endswith(".cursor/mcp.json"):
        return "cursor"
    if any("serverUrl" in e for e in entries) or name == "mcp_config.json":
        return "windsurf"
    if any("alwaysAllow" in e or "autoApprove" in e for e in entries) or "cline" in name:
        return "cline"
    return "generic"


def _infer_transport(entry: Mapping[str, Any], fmt: str = "generic") -> Transport:
    declared = entry.get("type", entry.get("transport"))
    if isinstance(declared, dict):  # e.g. {"type": "stdio"}
        declared = declared.get("type")
    has_cmd = isinstance(entry.get("command"), str)
    has_url = any(isinstance(entry.get(k), str) for k in _URL_KEYS)
    if isinstance(declared, str):
        mapped = _TYPE_MAP.get(declared.strip().lower().replace(" ", ""))
        if mapped is not None:
            return mapped
        return Transport.UNKNOWN
    if has_cmd and not has_url:
        return Transport.STDIO
    if has_url and not has_cmd:
        # Cline documents SSE as the default when `type` is omitted.
        return Transport.SSE if fmt == "cline" else Transport.STREAMABLE_HTTP
    return Transport.UNKNOWN


def _server(
    doc: Document, ptr: str, name: str, entry: Mapping[str, Any], fmt: str
) -> ServerDefinition:
    def cv(sub: str, value: Any) -> ConfigValue | None:
        text = _scalar(value)
        return None if text is None else ConfigValue(text, doc.location(f"{ptr}/{sub}"))

    command = cv("command", entry.get("command")) if isinstance(entry.get("command"), str) else None
    args: list[ConfigValue] = []
    raw_args = entry.get("args")
    if isinstance(raw_args, list):
        for i, a in enumerate(raw_args):
            v = cv(f"args/{i}", a)
            if v is not None:
                args.append(v)
    env: list[tuple[str, ConfigValue]] = []
    raw_env = entry.get("env")
    if isinstance(raw_env, dict):
        for k, v in raw_env.items():
            value = cv(f"env/{escape_pointer(str(k))}", v)
            if value is not None:
                env.append((str(k), value))
    url = None
    for key in _URL_KEYS:
        if isinstance(entry.get(key), str):
            url = cv(key, entry[key])
            break
    headers: list[tuple[str, ConfigValue]] = []
    raw_headers = entry.get("headers")
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            value = cv(f"headers/{escape_pointer(str(k))}", v)
            if value is not None:
                headers.append((str(k), value))
    auto: list[ConfigValue] = []
    for key in ("alwaysAllow", "autoApprove"):
        raw = entry.get(key)
        if raw is True:
            auto.append(ConfigValue("*", doc.location(f"{ptr}/{key}")))
        elif isinstance(raw, list):
            for i, item in enumerate(raw):
                v = cv(f"{key}/{i}", item)
                if v is not None:
                    auto.append(v)
    return ServerDefinition(
        name=name,
        client_format=fmt,
        transport=_infer_transport(entry, fmt),
        location=doc.location(ptr),
        command=command,
        args=tuple(args),
        env=tuple(env),
        url=url,
        headers=tuple(headers),
        disabled=entry.get("disabled") is True or entry.get("enabled") is False,
        auto_approve=tuple(auto),
        raw=entry,
    )


CLIENT_FORMATS = (
    "claude_desktop",
    "mcp_json",
    "claude_code_user",
    "cursor",
    "windsurf",
    "cline",
    "copilot",
    "vscode",
    "vscode_settings",
    "codex",
    "generic",
)


def adapt(doc: Document, forced: str | None = None) -> tuple[list[ClientConfig], list[Diagnostic]]:
    """`forced` overrides structural format detection for `mcpServers` maps."""
    configs: list[ClientConfig] = []
    diags: list[Diagnostic] = []
    maps = list(_server_maps(doc, forced))
    if not maps:
        return configs, diags
    by_format: dict[str, list[ServerDefinition]] = {}
    for map_ptr, fmt, servers in maps:
        for name, entry in servers.items():
            ptr = f"{map_ptr}/{escape_pointer(str(name))}"
            if not isinstance(entry, dict):
                diags.append(
                    Diagnostic(
                        code="normalise.invalid_server_entry",
                        file=doc.path,
                        message=f"server entry at {ptr} is not an object",
                    )
                )
                continue
            by_format.setdefault(fmt, []).append(_server(doc, ptr, str(name), entry, fmt))
    settings: dict[str, ConfigValue] = {}
    if isinstance(doc.root, dict):
        for key, value in doc.root.items():
            text = _scalar(value)
            if text is not None:
                settings[str(key)] = ConfigValue(text, doc.location(f"/{escape_pointer(str(key))}"))
    for fmt, found in by_format.items():
        configs.append(
            ClientConfig(
                path=doc.path,
                client_format=fmt,
                servers=tuple(found),
                settings=settings,
                duplicate_keys=doc.duplicate_keys,
            )
        )
    return configs, diags
