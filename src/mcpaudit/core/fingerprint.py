"""Stable finding identifiers (ARCHITECTURE.md section 6, DECISIONS D-08).

The fingerprint covers where and what was found, never the secret value,
so it is stable across runs and machines and safe to store in baselines.
"""

from __future__ import annotations

import hashlib

from mcpaudit.core.enums import AffectedType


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
