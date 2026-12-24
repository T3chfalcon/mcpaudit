"""Normalisation of every supported input format (FR-IN-02, FR-NM-01..03)."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcpaudit.core.artifacts import (
    Artifact,
    ClientConfig,
    DependencyManifest,
    Document,
    OAuthMetadata,
    ServerDefinition,
    ToolCatalog,
    ValueKind,
)
from mcpaudit.core.enums import Transport
from mcpaudit.core.limits import Limits
from mcpaudit.ingest.discovery import SourceFile
from mcpaudit.ingest.loaders import load_document
from mcpaudit.ingest.normalise import normalise

FIX = Path(__file__).parents[1] / "fixtures"


def artifacts_for(rel: str, name: str | None = None) -> list[Artifact]:
    data = (FIX / rel).read_bytes()
    doc = load_document(SourceFile(rel_path=name or rel, data=data), Limits())
    assert isinstance(doc, Document), doc
    found, diags = normalise(doc)
    assert not [d for d in diags if d.code == "normalise.adapter_error"]
    return found


def servers(found: list[Artifact]) -> dict[str, ServerDefinition]:
    return {a.name: a for a in found if isinstance(a, ServerDefinition)}


def test_claude_desktop() -> None:
    found = artifacts_for(
        "configs/claude_desktop/claude_desktop_config.json", "claude_desktop_config.json"
    )
    s = servers(found)
    assert set(s) == {"filesystem", "github"}
    fs = s["filesystem"]
    assert fs.client_format == "claude_desktop"
    assert fs.transport is Transport.STDIO
    assert fs.command is not None and fs.command.value == "npx"
    assert [a.value for a in fs.args][-1] == "/Users/dev/projects"
    assert fs.args[2].location.pointer == "/mcpServers/filesystem/args/2"
    assert fs.args[2].location.line == 5
    env = dict(s["github"].env)
    assert env["GITHUB_PERSONAL_ACCESS_TOKEN"].kind is ValueKind.REFERENCE


def test_vscode_jsonc_with_inputs() -> None:
    found = artifacts_for("configs/vscode/.vscode/mcp.json", ".vscode/mcp.json")
    s = servers(found)
    assert s["fetch"].transport is Transport.STDIO
    assert s["remote"].transport is Transport.STREAMABLE_HTTP
    assert s["legacy"].transport is Transport.SSE
    assert s["remote"].client_format == "vscode"
    auth = dict(s["remote"].headers)["Authorization"]
    assert (
        auth.kind is ValueKind.LITERAL
    )  # "Bearer ${input:...}" is templated, not a bare reference


def test_cursor_remote() -> None:
    s = servers(artifacts_for("configs/cursor/.cursor/mcp.json", ".cursor/mcp.json"))
    assert s["docs"].client_format == "cursor"
    assert s["docs"].transport is Transport.STREAMABLE_HTTP
    assert s["docs"].url is not None and s["docs"].url.value.startswith("https://")


def test_codex_toml() -> None:
    s = servers(artifacts_for("configs/codex/config.toml", "config.toml"))
    assert s["time"].client_format == "codex"
    assert dict(s["time"].env)["TZ"].value == "UTC"
    assert s["time"].args[1].location.pointer == "/mcp_servers/time/args/1"


def test_claude_user_config_projects_and_settings() -> None:
    found = artifacts_for("configs/claude_user/.claude.json", ".claude.json")
    s = servers(found)
    assert set(s) == {"global-tool", "db"}
    assert s["db"].location.pointer == "/projects/~1home~1dev~1app/mcpServers/db"
    cfg = next(a for a in found if isinstance(a, ClientConfig))
    assert cfg.settings["enableAllProjectMcpServers"].value == "true"


def test_windsurf_server_url() -> None:
    s = servers(artifacts_for("configs/windsurf/mcp_config.json", "mcp_config.json"))
    assert s["remote"].client_format == "windsurf"
    assert s["remote"].transport is Transport.STREAMABLE_HTTP


def test_cline_auto_approve_and_disabled() -> None:
    s = servers(artifacts_for("configs/cline/cline_mcp_settings.json", "cline_mcp_settings.json"))
    assert [v.value for v in s["shell"].auto_approve] == ["run_command"]
    assert s["shell"].disabled is False
    assert s["off"].disabled is True
    assert [v.value for v in s["off"].auto_approve] == ["*"]


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ('{"command": "x"}', Transport.STDIO),
        ('{"url": "https://x"}', Transport.STREAMABLE_HTTP),
        ('{"type": "streamable-http", "url": "https://x"}', Transport.STREAMABLE_HTTP),
        ('{"type": "sse", "url": "https://x/sse"}', Transport.SSE),
        ('{"command": "x", "url": "https://x"}', Transport.UNKNOWN),
        ('{"type": "carrier-pigeon", "command": "x"}', Transport.UNKNOWN),
        ('{"transport": {"type": "stdio"}, "command": "x"}', Transport.STDIO),
    ],
)
def test_transport_inference(entry: str, expected: Transport) -> None:
    text = '{"mcpServers": {"s": ' + entry + "}}"
    doc = load_document(SourceFile("m.json", text.encode()), Limits())
    assert isinstance(doc, Document)
    found, _ = normalise(doc)
    assert servers(found)["s"].transport is expected


def test_tool_catalog_export_format() -> None:
    found = artifacts_for("catalogs/tools_list.json")
    cat = next(a for a in found if isinstance(a, ToolCatalog))
    assert cat.server_name == "files"
    assert [t.name for t in cat.tools] == ["read_file", "write_file"]
    assert cat.tools[0].annotations == {"readOnlyHint": True}
    assert cat.tools[0].description is not None
    assert cat.tools[0].description.location.pointer == "/tools/0/description"
    assert cat.resources[0].uri == "file:///README.md"
    assert cat.prompts[0].arguments[0]["name"] == "code"
    assert cat.instructions is not None and cat.instructions.value.startswith("Use")


def test_tool_catalog_jsonrpc_initialize_and_bare_list() -> None:
    rpc = next(
        a for a in artifacts_for("catalogs/jsonrpc_tools.json") if isinstance(a, ToolCatalog)
    )
    assert rpc.tools[0].location.pointer == "/result/tools/0"
    init = next(a for a in artifacts_for("catalogs/initialize.json") if isinstance(a, ToolCatalog))
    assert init.server_name == "demo" and init.instructions is not None
    bare = next(a for a in artifacts_for("catalogs/bare_list.json") if isinstance(a, ToolCatalog))
    assert bare.tools[0].location.pointer == "/0"


def test_package_json_is_not_a_tool_catalog() -> None:
    found = artifacts_for("deps/package.json", "package.json")
    assert not any(isinstance(a, ToolCatalog | ClientConfig) for a in found)


def test_package_json() -> None:
    found = artifacts_for("deps/package.json", "package.json")
    m = next(a for a in found if isinstance(a, DependencyManifest))
    deps = {d.name: d for d in m.dependencies}
    assert deps["zod"].resolved_version == "3.25.76"
    assert deps["@modelcontextprotocol/sdk"].resolved_version is None
    assert deps["left"].source == "git"
    assert deps["local"].source == "path"
    assert deps["typescript"].dev is True
    assert dict(m.scripts)["postinstall"].value == "node setup.js"


def test_package_lock_v3() -> None:
    found = artifacts_for("deps/package-lock.json", "package-lock.json")
    m = next(a for a in found if isinstance(a, DependencyManifest))
    deps = {d.name: d for d in m.dependencies}
    assert m.is_lockfile
    assert deps["zod"].resolved_version == "3.25.76"
    assert deps["b"].dev is True
    assert deps["linked"].source == "path"


def test_requirements() -> None:
    data = (FIX / "deps/requirements.txt").read_bytes()
    doc = load_document(SourceFile("requirements.txt", data), Limits())
    assert isinstance(doc, Document)
    found, diags = normalise(doc)
    m = next(a for a in found if isinstance(a, DependencyManifest))
    deps = {d.name: d for d in m.dependencies}
    assert deps["mcp"].resolved_version == "1.9.4"
    assert deps["mcp"].location.line == 2
    assert deps["httpx"].resolved_version is None
    assert "requests" in deps  # canonicalised
    assert deps["pkg2"].source == "url"
    assert any(d.source == "git" for d in m.dependencies)
    assert m.options[0].value.startswith("--extra-index-url")
    assert [d.code for d in diags] == ["normalise.invalid_requirement"]


def test_pyproject() -> None:
    found = artifacts_for("deps/pyproject.toml", "pyproject.toml")
    m = next(a for a in found if isinstance(a, DependencyManifest))
    deps = {d.name: d for d in m.dependencies}
    assert deps["mcp"].resolved_version == "1.9.4"
    assert deps["pytest"].dev is True
    assert deps["fancy-lib"].source == "git"
    assert "python" not in deps


def test_server_json_packages_and_remotes() -> None:
    found = artifacts_for("registry/server.json", "server.json")
    manifests = {a.ecosystem: a for a in found if isinstance(a, DependencyManifest)}
    assert manifests["npm"].dependencies[0].name == "@example/weather-mcp"
    assert manifests["pypi"].dependencies[0].name == "weather-mcp"
    s = servers(found)
    remote = s["io.example/weather#remote0"]
    assert remote.transport is Transport.STREAMABLE_HTTP
    assert dict(remote.headers)["X-API-Key"].kind is ValueKind.EMPTY


def test_oauth_metadata() -> None:
    a = next(x for x in artifacts_for("oauth/as_metadata.json") if isinstance(x, OAuthMetadata))
    assert a.metadata_type == "authorization_server"
    p = next(x for x in artifacts_for("oauth/prm.json") if isinstance(x, OAuthMetadata))
    assert p.metadata_type == "protected_resource"


@pytest.mark.parametrize("name", ["wrong_shapes.json", "bad_entries.json"])
def test_wrong_shapes_do_not_crash(name: str) -> None:
    data = (FIX / "malformed" / name).read_bytes()
    doc = load_document(SourceFile(name, data), Limits())
    assert isinstance(doc, Document)
    found, diags = normalise(doc)
    assert isinstance(found[0], Document)
    assert not [d for d in diags if d.code == "normalise.adapter_error"]


def test_bad_server_entries_are_reported() -> None:
    data = (FIX / "malformed/bad_entries.json").read_bytes()
    doc = load_document(SourceFile("bad_entries.json", data), Limits())
    assert isinstance(doc, Document)
    found, diags = normalise(doc)
    assert [d.code for d in diags] == ["normalise.invalid_server_entry"]
    y = servers(found)["y"]
    assert y.command is None and y.args == () and y.env == ()
    assert y.transport is Transport.UNKNOWN
