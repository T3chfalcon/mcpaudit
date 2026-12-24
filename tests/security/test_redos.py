"""THREAT_MODEL T-03 / T-04: adversarial inputs must be processed in bounded
time. Budgets are generous (CI machines vary) but far below what a
catastrophic-backtracking pattern would need on these inputs."""

from __future__ import annotations

import contextlib
import time

import pytest

from mcpaudit.core.artifacts import classify_value, contains_reference
from mcpaudit.core.redaction import Redactor, sweep
from mcpaudit.core.textsafe import escape_untrusted
from mcpaudit.ingest.jsonparse import JsonParseError, parse_json

# Wall-clock budgets are meaningless under coverage tracing (5-10x slower), so CI runs
# these separately: `pytest -m timing` without --cov.
pytestmark = pytest.mark.timing

N = 200_000
BUDGET_SECONDS = 5.0  # absolute backstop; see test_cost_grows_linearly

ADVERSARIAL = [
    "a" * N,
    "ghp_" + "A" * N,
    "Bearer " + "x" * N,
    "Bearer " + " " * N,
    "postgres://" + "u" * 300 + ":" + "p" * N,
    "a://" * (N // 4),
    "-----BEGIN PRIVATE KEY-----" * 2000,
    "eyJ" + "a" * N + ".eyJ" + "b" * 1000,
    "${" * (N // 2),
    "{{" * (N // 2),
    "\\" * N,
    "sk-" + "-" * N,
]


def _timed(fn, arg: str) -> float:  # type: ignore[no-untyped-def]
    start = time.perf_counter()
    fn(arg)
    return time.perf_counter() - start


@pytest.mark.parametrize("payload", ADVERSARIAL, ids=lambda p: repr(p[:20]))
def test_redaction_and_classification_are_linear(payload: str) -> None:
    redactor = Redactor(["secretvalue1", "another-secret"])
    for fn in (sweep, redactor.redact, classify_value, contains_reference, escape_untrusted):
        assert _timed(fn, payload) < BUDGET_SECONDS, fn.__name__


@pytest.mark.parametrize(
    "payload",
    [
        '"' + "\\a" * N + '"',
        '"' + "a" * N,
        "[" * 60 + "1," * N,
        "1" * 4000 + "e" + "9" * N,
        '{"a":' * 60 + "0" + "}" * 60,
        "/*" + "*" * N,
        "// " + "x" * N,
        " " * N + "x",
    ],
    ids=lambda p: repr(p[:12]),
)
def test_json_parser_is_bounded(payload: str) -> None:
    def run(text: str) -> None:
        with contextlib.suppress(JsonParseError):
            parse_json(text)

    assert _timed(run, payload) < BUDGET_SECONDS


def test_large_valid_document_parses_quickly() -> None:
    body = ",".join(f'"k{i}": {{"command": "node", "args": ["a", "b"]}}' for i in range(25_000))
    text = '{"mcpServers": {' + body + "}}"
    assert len(text) > 1_000_000
    assert _timed(parse_json, text) < 10.0


@pytest.mark.parametrize(
    "make",
    [
        lambda n: "[" + "1," * n + "1]",
        lambda n: "{" + ",".join(f'"k{i}": "v"' for i in range(n)) + "}",
        lambda n: '"' + "\\n" * n + '"',
        lambda n: "Bearer " + "x" * (n * 10),
    ],
    ids=["array", "object", "escapes", "bearer"],
)
def test_cost_grows_linearly(make) -> None:  # type: ignore[no-untyped-def]
    """Machine-independent check: 4x input must cost far less than 16x (quadratic)."""

    def run(text: str) -> None:
        with contextlib.suppress(JsonParseError):
            parse_json(text)
        sweep(text)

    small, large = make(20_000), make(80_000)
    run(small)  # warm up
    t_small = min(_timed(run, small) for _ in range(3))
    t_large = min(_timed(run, large) for _ in range(3))
    assert t_large < max(t_small, 0.005) * 8


RULE_PAYLOADS = [
    "ignore " * 20_000,
    "![" * 40_000,
    "[x](https://a/?" + "{" * 40_000,
    "do not " * 20_000 + "tell",
    "silently " * 20_000,
    "send " * 20_000 + " to",
    "before calling " * 10_000,
    "include " * 10_000 + "credentials",
    "A" * 100_000,
    "~/.ssh " * 10_000,
    "<!--" * 20_000,
    "\u200b" * 50_000,
    "sk-" * 30_000,
    "postgres://" + "a:" * 30_000,
    "-----BEGIN PRIVATE KEY-----" * 3_000,
]


@pytest.mark.parametrize("payload", RULE_PAYLOADS, ids=lambda p: repr(p[:16]))
def test_full_ruleset_bounded_on_adversarial_metadata(payload: str, tmp_path) -> None:  # type: ignore[no-untyped-def]
    import json

    from mcpaudit.engine import Engine, ScanRequest

    (tmp_path / "tools.json").write_text(
        json.dumps(
            {
                "server": "x",
                "tools": [
                    {
                        "name": "t",
                        "description": payload,
                        "inputSchema": {
                            "type": "object",
                            "properties": {"url": {"type": "string", "description": payload}},
                        },
                    }
                ],
            }
        )
    )
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "s": {
                        "command": "bash",
                        "args": ["-c", payload[:20_000]],
                        "env": {"API_SECRET": payload},
                        "url": "https://x/?" + payload[:5_000],
                    }
                }
            }
        )
    )
    start = time.perf_counter()
    result = Engine().scan(ScanRequest(tmp_path))
    elapsed = time.perf_counter() - start
    assert not [c for c in result.checks if c.status.value == "error"]
    assert elapsed < 8.0, elapsed  # quadratic regressions took >10 s here
