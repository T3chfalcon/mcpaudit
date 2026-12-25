"""Stable finding identifiers (ARCHITECTURE.md section 6, DECISIONS D-08).

The fingerprint covers where and what was found, never the secret value,
so it is stable across runs and machines and safe to store in baselines.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from mcpaudit.core.enums import AffectedType
from mcpaudit.core.textsafe import safe_snippet


def finding_fingerprint(
    rule_id: str,
    file: str,
    pointer: str,
    affected_type: AffectedType,
    affected_name: str,
    discriminator: str = "",
) -> str:
    material = "\0".join(
        [rule_id, file, pointer, affected_type.value, affected_name, discriminator]
    ).encode("utf-8", "surrogatepass")
    return "MCPA-" + hashlib.sha256(material).hexdigest()[:16]


def tool_definition_hash(
    name: str,
    title: str | None,
    description: str | None,
    input_schema: Any,
    annotations: Any,
) -> str:
    """SHA-256 of a tool's model-visible definition, canonicalised (sorted keys)."""
    material = json.dumps(
        {
            "name": name,
            "title": title,
            "description": description,
            "inputSchema": input_schema,
            "annotations": annotations,
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(material.encode("utf-8", "surrogatepass")).hexdigest()


def tool_key(server: str, tool: str) -> str:
    """Key for tool definition hashes. Names are display-escaped (idempotent), so keys built
    from stored fingerprints and from live artifacts always agree."""
    return f"{safe_snippet(server, 200)}\x00{safe_snippet(tool, 200)}"
