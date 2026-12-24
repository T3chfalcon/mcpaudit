from __future__ import annotations

from mcpaudit.core.artifacts import Document
from mcpaudit.core.limits import Limits
from mcpaudit.core.models import Diagnostic
from mcpaudit.ingest.discovery import SourceFile
from mcpaudit.ingest.loaders import load_document


def load(name: str, data: bytes, limits: Limits | None = None) -> Document | Diagnostic:
    return load_document(SourceFile(rel_path=name, data=data), limits or Limits())


def test_json_with_bom() -> None:
    doc = load("a.json", b'\xef\xbb\xbf{"a": 1}')
    assert isinstance(doc, Document) and doc.root == {"a": 1}


def test_invalid_utf8() -> None:
    diag = load("a.json", b'{"a": "\xff"}')
    assert isinstance(diag, Diagnostic) and diag.code == "decode.invalid_text"


def test_binary_content() -> None:
    diag = load("a.json", b"\x00\x01\x02")
    assert isinstance(diag, Diagnostic) and diag.code == "decode.invalid_text"


def test_malformed_json_reports_position_only() -> None:
    diag = load("a.json", b'{"token": "sk-ant-SECRETVALUE0000000000" ,, }')
    assert isinstance(diag, Diagnostic)
    assert diag.code == "parse.invalid_json"
    assert "line 1" in diag.message
    assert "SECRET" not in diag.message


def test_duplicate_keys_carried_to_document() -> None:
    doc = load("a.json", b'{"mcpServers": {"x": {}, "x": {}}}')
    assert isinstance(doc, Document)
    assert doc.duplicate_keys[0].key == "x"
    assert doc.duplicate_keys[0].locations[1].line == 1


def test_toml() -> None:
    doc = load("config.toml", b'[mcp_servers.a]\ncommand = "node"\n')
    assert isinstance(doc, Document) and doc.root["mcp_servers"]["a"]["command"] == "node"


def test_invalid_toml() -> None:
    diag = load("config.toml", b"[a\nb = ")
    assert isinstance(diag, Diagnostic) and diag.code == "parse.invalid_toml"


def test_toml_depth_limit() -> None:
    nested = "a = " + "[" * 10 + "]" * 10
    diag = load("x.toml", nested.encode(), Limits(max_json_depth=5))
    assert isinstance(diag, Diagnostic) and diag.code == "limit.json_depth"


def test_requirements_as_text() -> None:
    doc = load("requirements.txt", b"requests==2.0\n")
    assert isinstance(doc, Document) and doc.format == "text" and doc.root is None


def test_unsupported_extension() -> None:
    diag = load("a.yaml", b"a: 1")
    assert isinstance(diag, Diagnostic) and diag.code == "skip.unsupported_format"
