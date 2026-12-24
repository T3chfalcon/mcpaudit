"""OAuth metadata documents and MCP registry server.json remotes."""

from __future__ import annotations

from typing import Any

from mcpaudit.core.artifacts import (
    ClientConfig,
    ConfigValue,
    Document,
    OAuthMetadata,
    ServerDefinition,
)
from mcpaudit.core.enums import Transport
from mcpaudit.ingest.adapters.dependencies import is_server_json

_REMOTE_TYPES = {
    "streamable-http": Transport.STREAMABLE_HTTP,
    "streamable_http": Transport.STREAMABLE_HTTP,
    "http": Transport.STREAMABLE_HTTP,
    "sse": Transport.SSE,
}


def adapt_oauth(doc: Document) -> list[OAuthMetadata]:
    root = doc.root
    if not isinstance(root, dict):
        return []
    if isinstance(root.get("issuer"), str) and (
        "authorization_endpoint" in root or "token_endpoint" in root
    ):
        return [
            OAuthMetadata(
                path=doc.path,
                metadata_type="authorization_server",
                data=root,
                location=doc.location(""),
            )
        ]
    if isinstance(root.get("redirect_uris"), list) and (
        "client_id" in root or "client_name" in root or "grant_types" in root
    ):
        return [
            OAuthMetadata(
                path=doc.path, metadata_type="client", data=root, location=doc.location("")
            )
        ]
    if isinstance(root.get("resource"), str) and "authorization_servers" in root:
        return [
            OAuthMetadata(
                path=doc.path,
                metadata_type="protected_resource",
                data=root,
                location=doc.location(""),
            )
        ]
    return []


def adapt_server_json(doc: Document) -> list[ClientConfig]:
    root: Any = doc.root
    if not is_server_json(root) or not isinstance(root.get("remotes"), list):
        return []
    servers: list[ServerDefinition] = []
    name = str(root.get("name", "server"))
    for i, remote in enumerate(root["remotes"]):
        if not isinstance(remote, dict) or not isinstance(remote.get("url"), str):
            continue
        ptr = f"/remotes/{i}"
        rtype = remote.get("type") or remote.get("transport_type")
        transport = (
            _REMOTE_TYPES.get(rtype.lower(), Transport.UNKNOWN)
            if isinstance(rtype, str)
            else Transport.STREAMABLE_HTTP
        )
        headers: list[tuple[str, ConfigValue]] = []
        raw_headers = remote.get("headers")
        if isinstance(raw_headers, list):  # registry schema: [{name, value, isSecret, ...}]
            for j, h in enumerate(raw_headers):
                if isinstance(h, dict) and isinstance(h.get("name"), str):
                    value = h.get("value", h.get("default", ""))
                    headers.append(
                        (
                            h["name"],
                            ConfigValue(
                                str(value) if value is not None else "",
                                doc.location(f"{ptr}/headers/{j}"),
                            ),
                        )
                    )
        servers.append(
            ServerDefinition(
                name=f"{name}#remote{i}",
                client_format="server_json",
                transport=transport,
                location=doc.location(ptr),
                url=ConfigValue(remote["url"], doc.location(f"{ptr}/url")),
                headers=tuple(headers),
                raw=remote,
            )
        )
    if not servers:
        return []
    return [
        ClientConfig(
            path=doc.path,
            client_format="server_json",
            servers=tuple(servers),
            duplicate_keys=doc.duplicate_keys,
        )
    ]
