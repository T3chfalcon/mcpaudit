"""A small, defensive JSON/JSONC parser that records source positions.

Why not just json.loads:
  * we need line/column for every value (findings point at exact lines),
  * duplicate object keys must be reported, not silently collapsed (FR-IN-03),
  * nesting depth and string length must be capped before allocation (T-03),
  * VS Code configs are JSONC (comments, trailing commas).

Scalars are decoded with the stdlib json module on the isolated token, so
escape handling and number parsing match the standard library. Error messages
never include document content.
"""

from __future__ import annotations

import bisect
import json
import re
from dataclasses import dataclass, field
from typing import Any

from mcpaudit.core.artifacts import escape_pointer

_WS = re.compile(r"[ \t\n\r]*+")
_STRING = re.compile(r'"(?:[^"\\\x00-\x1f]++|\\.)*+"', re.DOTALL)
_NUMBER = re.compile(r"-?(?:0|[1-9]\d*+)(?:\.\d++)?(?:[eE][+-]?\d++)?")


class JsonParseError(Exception):
    def __init__(self, message: str, offset: int, code: str = "parse.invalid_json") -> None:
        super().__init__(message)
        self.message = message
        self.offset = offset
        self.code = code
        self.line: int | None = None
        self.column: int | None = None


@dataclass
class RawDuplicate:
    pointer: str
    key: str
    offsets: list[int]


@dataclass
class ParsedJson:
    value: Any
    positions: dict[str, tuple[int, int]] = field(default_factory=dict)
    duplicates: list[tuple[str, str, list[tuple[int, int]]]] = field(default_factory=list)
    used_jsonc: bool = False


class _LineIndex:
    def __init__(self, text: str) -> None:
        self._starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def __call__(self, offset: int) -> tuple[int, int]:
        line = bisect.bisect_right(self._starts, offset)
        return line, offset - self._starts[line - 1] + 1


class _Parser:
    def __init__(
        self, text: str, max_depth: int, max_string_length: int, allow_jsonc: bool
    ) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.max_depth = max_depth
        self.max_string_length = max_string_length
        self.allow_jsonc = allow_jsonc
        self.used_jsonc = False
        self.offsets: dict[str, int] = {}
        self.duplicates: list[RawDuplicate] = []

    # -- lexical helpers -------------------------------------------------
    def skip(self) -> None:
        text = self.text
        while True:
            m = _WS.match(text, self.pos)
            self.pos = m.end() if m else self.pos
            if text.startswith("//", self.pos) or text.startswith("/*", self.pos):
                if not self.allow_jsonc:
                    raise JsonParseError("comments are not allowed", self.pos)
                self.used_jsonc = True
                if text.startswith("//", self.pos):
                    nl = text.find("\n", self.pos)
                    self.pos = self.n if nl == -1 else nl + 1
                else:
                    end = text.find("*/", self.pos + 2)
                    if end == -1:
                        raise JsonParseError("unterminated comment", self.pos)
                    self.pos = end + 2
                continue
            return

    def expect(self, ch: str) -> None:
        if self.pos >= self.n or self.text[self.pos] != ch:
            raise JsonParseError(f"expected '{ch}'", self.pos)
        self.pos += 1

    # -- grammar ---------------------------------------------------------
    def parse(self) -> Any:
        self.skip()
        if self.pos >= self.n:
            raise JsonParseError("empty document", self.pos)
        value = self.value("", 0)
        self.skip()
        if self.pos != self.n:
            raise JsonParseError("unexpected data after the top-level value", self.pos)
        return value

    def value(self, pointer: str, depth: int) -> Any:
        if self.pos >= self.n:
            raise JsonParseError("unexpected end of document", self.pos)
        self.offsets[pointer] = self.pos
        ch = self.text[self.pos]
        if ch == "{":
            return self.obj(pointer, depth + 1)
        if ch == "[":
            return self.arr(pointer, depth + 1)
        if ch == '"':
            return self.string()
        if ch == "-" or ch.isdigit():
            return self.number()
        for literal, result in (("true", True), ("false", False), ("null", None)):
            if self.text.startswith(literal, self.pos):
                self.pos += len(literal)
                return result
        raise JsonParseError("unexpected character", self.pos)

    def _check_depth(self, depth: int) -> None:
        if depth > self.max_depth:
            raise JsonParseError(
                f"nesting deeper than {self.max_depth} levels", self.pos, "limit.json_depth"
            )

    def obj(self, pointer: str, depth: int) -> dict[str, Any]:
        self._check_depth(depth)
        self.pos += 1
        result: dict[str, Any] = {}
        key_offsets: dict[str, int] = {}
        self.skip()
        if self.pos < self.n and self.text[self.pos] == "}":
            self.pos += 1
            return result
        while True:
            self.skip()
            if self.pos < self.n and self.text[self.pos] == "}":  # trailing comma
                if not self.allow_jsonc:
                    raise JsonParseError("trailing comma", self.pos)
                self.used_jsonc = True
                self.pos += 1
                return result
            if self.pos >= self.n or self.text[self.pos] != '"':
                raise JsonParseError("expected a string key", self.pos)
            key_offset = self.pos
            key = self.string()
            self.skip()
            self.expect(":")
            self.skip()
            child = f"{pointer}/{escape_pointer(key)}"
            if key in key_offsets:
                dup = next(
                    (d for d in self.duplicates if d.pointer == pointer and d.key == key), None
                )
                if dup is None:
                    self.duplicates.append(
                        RawDuplicate(pointer, key, [key_offsets[key], key_offset])
                    )
                else:
                    dup.offsets.append(key_offset)
            key_offsets[key] = key_offset
            result[key] = self.value(child, depth)  # last value wins, as in json.loads
            self.skip()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
                continue
            self.expect("}")
            return result

    def arr(self, pointer: str, depth: int) -> list[Any]:
        self._check_depth(depth)
        self.pos += 1
        result: list[Any] = []
        self.skip()
        if self.pos < self.n and self.text[self.pos] == "]":
            self.pos += 1
            return result
        while True:
            self.skip()
            if self.pos < self.n and self.text[self.pos] == "]":
                if not self.allow_jsonc:
                    raise JsonParseError("trailing comma", self.pos)
                self.used_jsonc = True
                self.pos += 1
                return result
            result.append(self.value(f"{pointer}/{len(result)}", depth))
            self.skip()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
                continue
            self.expect("]")
            return result

    def string(self) -> str:
        m = _STRING.match(self.text, self.pos)
        if m is None:
            raise JsonParseError("invalid or unterminated string", self.pos)
        token = m.group(0)
        if len(token) - 2 > self.max_string_length:
            raise JsonParseError(
                f"string longer than {self.max_string_length} characters",
                self.pos,
                "limit.string_length",
            )
        try:
            decoded: str = json.loads(token)
        except ValueError:
            raise JsonParseError("invalid escape sequence in string", self.pos) from None
        self.pos = m.end()
        return decoded

    def number(self) -> int | float:
        m = _NUMBER.match(self.text, self.pos)
        if m is None or m.end() == self.pos:
            raise JsonParseError("invalid number", self.pos)
        try:
            number: int | float = json.loads(m.group(0))
        except ValueError:  # e.g. integer longer than Python's digit limit
            raise JsonParseError("number too large", self.pos, "limit.number_size") from None
        self.pos = m.end()
        return number


def parse_json(
    text: str,
    *,
    max_depth: int = 64,
    max_string_length: int = 1024 * 1024,
    allow_jsonc: bool = True,
) -> ParsedJson:
    parser = _Parser(text, max_depth, max_string_length, allow_jsonc)
    index = _LineIndex(text)
    try:
        value = parser.parse()
    except JsonParseError as exc:
        exc.line, exc.column = index(min(exc.offset, len(text)))
        raise
    except RecursionError:
        err = JsonParseError(
            "document nesting exceeds interpreter limits", parser.pos, "limit.json_depth"
        )
        err.line, err.column = index(min(parser.pos, len(text)))
        raise err from None
    positions = {ptr: index(off) for ptr, off in parser.offsets.items()}
    duplicates = [(d.pointer, d.key, [index(o) for o in d.offsets]) for d in parser.duplicates]
    return ParsedJson(value, positions, duplicates, parser.used_jsonc)
