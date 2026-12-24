"""Bytes -> Document. Safe parsers only (THREAT_MODEL T-02).

JSON/JSONC: in-house parser (jsonparse). TOML: stdlib tomllib.
requirements*.txt: kept as text. Nothing is evaluated.
"""

from __future__ import annotations

import tomllib
from typing import Any

from mcpaudit.core.artifacts import Document, DuplicateKey
from mcpaudit.core.limits import Limits
from mcpaudit.core.models import Diagnostic, SourceLocation
from mcpaudit.ingest.discovery import SourceFile
from mcpaudit.ingest.jsonparse import JsonParseError, parse_json


def file_format(rel_path: str) -> str | None:
    lower = rel_path.rsplit("/", 1)[-1].lower()
    if lower.endswith((".json", ".jsonc")):
        return "json"
    if lower.endswith(".toml"):
        return "toml"
    if lower.endswith(".txt"):
        return "text"
    return None


def decode(data: bytes) -> str:
    """Strict UTF-8 (BOM tolerated). Raises ValueError on binary or invalid text."""
    if b"\x00" in data:
        raise ValueError("file contains NUL bytes (binary content)")
    return data.decode("utf-8-sig")


def _depth_and_strings_ok(value: Any, limits: Limits) -> str | None:
    """Iterative check for TOML trees (tomllib has no limits of its own)."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict | list):
            if depth + 1 > limits.max_json_depth:
                return "limit.json_depth"
            children = node.values() if isinstance(node, dict) else node
            stack.extend((c, depth + 1) for c in children)
            if isinstance(node, dict) and any(len(k) > limits.max_string_length for k in node):
                return "limit.string_length"
        elif isinstance(node, str) and len(node) > limits.max_string_length:
            return "limit.string_length"
    return None


def load_document(source: SourceFile, limits: Limits) -> Document | Diagnostic:
    fmt = file_format(source.rel_path)
    if fmt is None:
        return Diagnostic(
            code="skip.unsupported_format", file=source.rel_path, message="unsupported file type"
        )
    try:
        text = decode(source.data)
    except ValueError:
        return Diagnostic(
            code="decode.invalid_text", file=source.rel_path, message="file is not valid UTF-8 text"
        )

    if fmt == "json":
        try:
            parsed = parse_json(
                text, max_depth=limits.max_json_depth, max_string_length=limits.max_string_length
            )
        except JsonParseError as exc:
            return Diagnostic(
                code=exc.code,
                file=source.rel_path,
                message=f"{exc.message} at line {exc.line}, column {exc.column}",
            )
        dups = tuple(
            DuplicateKey(
                pointer=ptr,
                key=key,
                locations=tuple(
                    SourceLocation(file=source.rel_path, pointer=ptr, line=ln, column=col)
                    for ln, col in positions
                ),
            )
            for ptr, key, positions in parsed.duplicates
        )
        return Document(
            path=source.rel_path,
            format="json",
            root=parsed.value,
            text=text,
            positions=parsed.positions,
            duplicate_keys=dups,
        )

    if fmt == "toml":
        try:
            value = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            line = getattr(exc, "lineno", None)
            where = f" at line {line}" if line else ""
            return Diagnostic(
                code="parse.invalid_toml", file=source.rel_path, message=f"invalid TOML{where}"
            )
        except (ValueError, RecursionError):
            return Diagnostic(
                code="parse.invalid_toml",
                file=source.rel_path,
                message="TOML document exceeds parser limits",
            )
        problem = _depth_and_strings_ok(value, limits)
        if problem is not None:
            return Diagnostic(
                code=problem, file=source.rel_path, message="TOML document exceeds limits"
            )
        return Document(path=source.rel_path, format="toml", root=value, text=text)

    return Document(path=source.rel_path, format="text", root=None, text=text)
