"""Case table infrastructure for per-rule tests.

Fake credentials are assembled at runtime from fragments so no complete
token-shaped string exists in the repository (keeps secret scanners and
push protection quiet). They are deterministic but not real.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def fake(seed: str, length: int, alphabet: str = ALPHABET) -> str:
    out = []
    counter = 0
    while len(out) < length:
        digest = hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        out.extend(alphabet[b % len(alphabet)] for b in digest)
        counter += 1
    return "".join(out[:length])


def gh_token(seed: str = "gh") -> str:
    return "gh" + "p_" + fake(seed, 36)


def aws_key_id(seed: str = "aws") -> str:
    return "AK" + "IA" + fake(seed, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def stripe_test(seed: str = "st") -> str:
    return "sk" + "_test_" + fake(seed, 24)


def jwt(seed: str = "jwt") -> str:
    def enc(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc({'sub': seed, 'exp': 1900000000})}.{fake(seed, 43)}"


def pem(encrypted: bool = False) -> str:
    kind = "ENCRYPTED PRIVATE KEY" if encrypted else "RSA PRIVATE KEY"
    body = "\n".join(fake("pem" + str(i), 64, ALPHABET + "+/") for i in range(4))
    return f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----"


def mcp(servers: dict[str, Any], **top: Any) -> str:
    return json.dumps({"mcpServers": servers, **top}, indent=2)


def stdio(command: str, *args: str, **extra: Any) -> dict[str, Any]:
    return {"command": command, "args": list(args), **extra}


def remote(url: str, **extra: Any) -> dict[str, Any]:
    return {"type": "http", "url": url, **extra}


def tool(
    name: str, description: str = "", props: dict[str, Any] | None = None, **extra: Any
) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": props or {}},
        **extra,
    }


def catalog(server: str, *tools: dict[str, Any], **extra: Any) -> str:
    return json.dumps({"server": server, "tools": list(tools), **extra}, indent=2)


S = {"type": "string"}


@dataclass(frozen=True)
class Case:
    rule: str
    polarity: str  # "positive" | "negative"
    name: str
    files: dict[str, str]
    count: int | None = None  # exact number of results (default: >=1 for positive)
    severity: str | None = None  # expected severity of every result
    confidence: str | None = None
    modifier: str | None = None  # modifier id expected in every result's rationale
    vulndb: bool = False
    expect_status: str | None = None  # check status expected instead of findings
    before: dict[str, str] | None = None  # earlier scan of the same project (history)
    notes: str = field(default="")

    @property
    def id(self) -> str:
        return f"{self.rule}:{self.polarity}:{self.name}"


def pos(rule: str, name: str, files: dict[str, str], **kw: Any) -> Case:
    return Case(rule, "positive", name, files, **kw)


def neg(rule: str, name: str, files: dict[str, str], **kw: Any) -> Case:
    return Case(rule, "negative", name, files, **kw)
