"""Tool / resource / prompt metadata adapter.

Accepted shapes (all are untrusted data):
  {"tools": [...], "resources": [...], "prompts": [...], "instructions": "...", "server": "name"}
  JSON-RPC responses: {"jsonrpc": "2.0", "result": {"tools": [...]}}
  initialize results: {"serverInfo": {...}, "instructions": "..."}
  a bare list of tool objects
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from mcpaudit.core.artifacts import (
    ConfigValue,
    Document,
    PromptDefinition,
    ResourceDefinition,
    ToolCatalog,
    ToolDefinition,
)


def _is_tool(item: Any) -> bool:
    return (
        isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and ("inputSchema" in item or "input_schema" in item or "description" in item)
    )


def _is_resource(item: Any) -> bool:
    return isinstance(item, dict) and isinstance(item.get("uri") or item.get("uriTemplate"), str)


def _is_prompt(item: Any) -> bool:
    return (
        isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and ("arguments" in item or "description" in item)
    )


def _text(doc: Document, ptr: str, value: Any) -> ConfigValue | None:
    return ConfigValue(value, doc.location(ptr)) if isinstance(value, str) else None


def _mapping(value: Any) -> Mapping[str, Any] | None:
    return value if isinstance(value, dict) else None


def adapt(doc: Document) -> list[ToolCatalog]:
    root = doc.root
    base = ""
    if isinstance(root, list):
        if root and all(_is_tool(i) for i in root):
            body: dict[str, Any] = {"tools": root}
            return [_build(doc, body, "", tools_ptr="")]
        return []
    if not isinstance(root, dict):
        return []
    body = root
    if isinstance(root.get("result"), dict) and "jsonrpc" in root:
        body = root["result"]
        base = "/result"
    tools = body.get("tools")
    resources = body.get("resources")
    templates = body.get("resourceTemplates")
    prompts = body.get("prompts")
    has_tools = isinstance(tools, list) and any(_is_tool(t) for t in tools)
    has_resources = any(
        isinstance(x, list) and any(_is_resource(r) for r in x) for x in (resources, templates)
    )
    has_prompts = isinstance(prompts, list) and any(_is_prompt(p) for p in prompts)
    has_instructions = isinstance(body.get("instructions"), str) and (
        "serverInfo" in body or "protocolVersion" in body or has_tools
    )
    if not (has_tools or has_resources or has_prompts or has_instructions):
        return []
    return [_build(doc, body, base, tools_ptr=f"{base}/tools")]


def _build(doc: Document, body: Mapping[str, Any], base: str, tools_ptr: str) -> ToolCatalog:
    tools: list[ToolDefinition] = []
    for i, t in enumerate(body.get("tools") or []):
        if not _is_tool(t):
            continue
        ptr = f"{tools_ptr}/{i}"
        tools.append(
            ToolDefinition(
                name=t["name"],
                location=doc.location(ptr),
                title=t.get("title") if isinstance(t.get("title"), str) else None,
                description=_text(doc, f"{ptr}/description", t.get("description")),
                input_schema=_mapping(t.get("inputSchema", t.get("input_schema"))),
                annotations=_mapping(t.get("annotations")),
            )
        )
    resources: list[ResourceDefinition] = []
    for key in ("resources", "resourceTemplates"):
        for i, r in enumerate(body.get(key) or []):
            if not _is_resource(r):
                continue
            ptr = f"{base}/{key}/{i}"
            resources.append(
                ResourceDefinition(
                    name=str(r.get("name", r.get("uri") or r.get("uriTemplate"))),
                    location=doc.location(ptr),
                    uri=r.get("uri") or r.get("uriTemplate"),
                    description=_text(doc, f"{ptr}/description", r.get("description")),
                )
            )
    prompts: list[PromptDefinition] = []
    for i, p in enumerate(body.get("prompts") or []):
        if not _is_prompt(p):
            continue
        ptr = f"{base}/prompts/{i}"
        args = p.get("arguments") if isinstance(p.get("arguments"), list) else []
        prompts.append(
            PromptDefinition(
                name=p["name"],
                location=doc.location(ptr),
                description=_text(doc, f"{ptr}/description", p.get("description")),
                arguments=tuple(a for a in args if isinstance(a, dict)),
            )
        )
    server_name = body.get("server") if isinstance(body.get("server"), str) else None
    info = body.get("serverInfo")
    if server_name is None and isinstance(info, dict) and isinstance(info.get("name"), str):
        server_name = info["name"]
    return ToolCatalog(
        path=doc.path,
        server_name=server_name,
        tools=tuple(tools),
        resources=tuple(resources),
        prompts=tuple(prompts),
        instructions=_text(doc, f"{base}/instructions", body.get("instructions")),
    )
