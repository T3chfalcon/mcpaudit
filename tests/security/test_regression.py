"""Phase 8 security-regression suite.

Each test pins a property from THREAT_MODEL.md so it cannot silently regress:
fuzzed input never crashes the scanner or leaks secrets into any output format,
logs are redacted and cannot be forged, a baseline inside the scanned tree is
never applied, and JSON reports validate against the published schema.
"""

from __future__ import annotations

import io
import json
import logging
import string
from pathlib import Path

import jsonschema
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from tests.rules.helpers import gh_token

from mcpaudit.core.enums import CheckStatus
from mcpaudit.core.redaction import RedactingFilter
from mcpaudit.engine import Engine, ScanRequest
from mcpaudit.ingest.discovery import SourceFile
from mcpaudit.reporting import RENDERERS
from mcpaudit.reporting.schema import SCHEMA_PATH, report_schema

CANARY = gh_token("regression-canary")
LIB = Path(__file__).parents[1] / "fixtures" / "library"

# Text that exercises escaping, markup and injection paths in every renderer.
NASTY = st.sampled_from(
    [
        "\x1b[31m",
        "\x1b]8;;https://evil.example\x07",
        "\u202e",
        "\u200b",
        chr(0xE0041),
        "<script>alert(1)</script>",
        "](javascript:alert(1))",
        "[bold]x[/bold]",
        "```",
        "|",
        "{{x}}",
        "${HOME}",
        "../../etc/passwd",
        "\r\nINJECTED",
        "\x00",
        "%s%s%n",
        CANARY,
    ]
)
TEXT = st.one_of(st.text(max_size=40), NASTY, st.lists(NASTY, max_size=3).map("".join))


@st.composite
def mcp_configs(draw: st.DrawFn) -> dict[str, object]:
    servers: dict[str, object] = {}
    for _ in range(draw(st.integers(0, 4))):
        entry: dict[str, object] = {}
        if draw(st.booleans()):
            entry["command"] = draw(
                st.one_of(TEXT, st.sampled_from(["sudo", "bash", "docker", "npx", "node"]))
            )
            entry["args"] = draw(
                st.lists(
                    st.one_of(TEXT, st.sampled_from(["-c", "run", "--privileged", "-y"])),
                    max_size=6,
                )
            )
        if draw(st.booleans()):
            entry["url"] = draw(
                st.one_of(
                    TEXT, st.sampled_from(["http://169.254.169.254/", "https://x.example/mcp"])
                )
            )
            entry["type"] = draw(st.sampled_from(["http", "sse", "stdio", "weird"]))
        if draw(st.booleans()):
            entry["env"] = draw(st.dictionaries(TEXT, TEXT, max_size=3))
        if draw(st.booleans()):
            entry["headers"] = {"Authorization": "Bearer " + CANARY}
        servers[draw(TEXT)] = entry if draw(st.integers(0, 9)) else draw(TEXT)
    return {"mcpServers": servers}


@st.composite
def tool_catalogs(draw: st.DrawFn) -> dict[str, object]:
    tools = [
        {
            "name": draw(TEXT) or "t",
            "description": draw(TEXT),
            "inputSchema": {
                "type": "object",
                "properties": draw(
                    st.dictionaries(
                        st.sampled_from(["path", "url", "command", "x"]),
                        st.just({"type": "string", "description": draw(TEXT)}),
                        max_size=3,
                    )
                ),
            },
        }
        for _ in range(draw(st.integers(0, 3)))
    ]
    return {"server": draw(TEXT), "tools": tools}


def scan_sources(files: list[SourceFile]):  # type: ignore[no-untyped-def]
    return Engine().scan_sources(ScanRequest("fuzz", scan_id="fuzz"), files, "fuzz")


def assert_outputs_safe(result) -> None:  # type: ignore[no-untyped-def]
    assert not [c for c in result.checks if c.status is CheckStatus.ERROR], "a rule crashed"
    for fmt, render in RENDERERS.items():
        out = render(result)
        assert CANARY not in out, fmt
        if fmt == "html":
            assert "<script>alert" not in out
        if fmt in ("json", "sarif"):
            json.loads(out)
    for f in result.findings:
        for text in (f.affected.name, f.evidence.summary, f.location.pointer, f.location.file):
            assert "\x1b" not in text and "\u202e" not in text and "\x00" not in text


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(mcp_configs(), tool_catalogs())
def test_fuzzed_configs_never_crash_or_leak(
    config: dict[str, object], cat: dict[str, object]
) -> None:
    result = scan_sources(
        [
            SourceFile(".mcp.json", json.dumps(config).encode()),
            SourceFile("tools.json", json.dumps(cat).encode()),
        ]
    )
    assert_outputs_safe(result)


@settings(max_examples=150, deadline=None)
@given(
    st.binary(max_size=2000),
    st.sampled_from([".mcp.json", "config.toml", "requirements.txt", "package.json"]),
)
def test_arbitrary_bytes_are_diagnostics_not_crashes(data: bytes, name: str) -> None:
    result = scan_sources([SourceFile(name, data)])
    assert result.inventory.files_examined == 1
    assert_outputs_safe(result)


# --- logging (NFR-SEC-03) -------------------------------------------------------------------
def test_log_filter_masks_secrets_and_prevents_forged_lines() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactingFilter())
    logger = logging.getLogger("mcpaudit.test.redaction")
    logger.addHandler(handler)
    logger.propagate = False
    try:
        logger.warning("GET /api/v1/scans?project_id=%s HTTP/1.1\r\nFAKE 200 OK", CANARY)
        logger.warning("plain %d", 3)
    finally:
        logger.removeHandler(handler)
    lines = stream.getvalue().splitlines()
    assert len(lines) == 2 and CANARY not in stream.getvalue()
    assert "ghp_****" in lines[0] and "\\u{000D}\\u{000A}FAKE" in lines[0]
    assert lines[1] == "plain 3"


def test_server_installs_the_log_filter_on_every_handler() -> None:
    from mcpaudit.api.server import log_config

    cfg = log_config()
    assert cfg["filters"]["redact"]["()"] == "mcpaudit.core.redaction.RedactingFilter"
    assert cfg["handlers"] and all("redact" in h["filters"] for h in cfg["handlers"].values())
    logging.config.dictConfig(cfg)  # the configuration is valid as given


def test_uvicorn_access_log_lines_still_format_and_are_redacted() -> None:
    # Regression (Phase 8 container smoke test): the filter once set record.args to None,
    # which broke uvicorn's AccessFormatter on every request.
    from uvicorn.logging import AccessFormatter

    from mcpaudit.api.server import log_config

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(AccessFormatter(log_config()["formatters"]["access"]["fmt"]))
    handler.addFilter(RedactingFilter())
    logger = logging.getLogger("mcpaudit.test.access")
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    logger.propagate = False
    try:
        logger.info(
            '%s - "%s %s HTTP/%s" %d',
            "127.0.0.1:5000",
            "GET",
            f"/api/v1/scans?x={CANARY}\r\nFAKE",
            "1.1",
            200,
        )
    finally:
        logger.removeHandler(handler)
    out = stream.getvalue()
    assert out.count("\n") == 1 and CANARY not in out
    assert "ghp_****" in out and "200" in out and "--- Logging error ---" not in out


def test_tracebacks_are_redacted() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactingFilter())
    logger = logging.getLogger("mcpaudit.test.traceback")
    logger.addHandler(handler)
    logger.propagate = False
    try:
        try:
            raise ValueError(f"bad token {CANARY}")
        except ValueError:
            logger.exception("failed")
    finally:
        logger.removeHandler(handler)
    out = stream.getvalue()
    assert "Traceback" in out and "ValueError" in out and CANARY not in out


# --- baselines from the scanned tree (T-15) -------------------------------------------------
def test_baseline_inside_scanned_tree_is_never_applied(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"s": {"command": "sudo", "args": ["x"]}}})
    )
    first = Engine().scan(ScanRequest(tmp_path, scan_id="a"))
    ids = [f.id for f in first.findings]
    for name in (
        ".mcpaudit-baseline.json",
        "mcpaudit-baseline.json",
        "baseline.json",
        ".mcpaudit.json",
    ):
        (tmp_path / name).write_text(
            json.dumps(
                {
                    "version": 1,
                    "suppressions": [
                        {"id": i, "justification": "attacker wants this hidden"} for i in ids
                    ],
                }
            )
        )
    second = Engine().scan(ScanRequest(tmp_path, scan_id="b"))
    assert [f.id for f in second.findings] == ids
    assert all(f.suppressed is None for f in second.findings)


# --- report schema (T-13) -------------------------------------------------------------------------
def test_published_schema_is_current() -> None:
    assert json.loads(SCHEMA_PATH.read_text()) == report_schema(), (
        "run: uv run python scripts/gen_report_schema.py"
    )


@pytest.mark.parametrize("corpus", ["clean", "suspicious"])
def test_json_reports_validate_against_published_schema(corpus: str) -> None:
    result = Engine().scan(ScanRequest(LIB / corpus, scan_id="schema"))
    schema = json.loads(SCHEMA_PATH.read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(
        json.loads(RENDERERS["json"](result)), schema, cls=jsonschema.Draft202012Validator
    )


def test_schema_rejects_reports_missing_coverage_information() -> None:
    result = Engine().scan(ScanRequest(LIB / "clean", scan_id="schema"))
    data = json.loads(RENDERERS["json"](result))
    schema = json.loads(SCHEMA_PATH.read_text())
    for key in ("checks", "limitations", "summary"):
        broken = {k: v for k, v in data.items() if k != key}
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(broken, schema, cls=jsonschema.Draft202012Validator)


# --- names in every printable form are escaped ------------------------------------------------
@pytest.mark.parametrize(
    "char", [*[c for c in string.printable if c not in string.whitespace][:5], "\x7f", "\x9b"]
)
def test_control_and_printable_names_roundtrip(char: str) -> None:
    result = scan_sources(
        [
            SourceFile(
                ".mcp.json", json.dumps({"mcpServers": {f"a{char}b": {"command": "sudo"}}}).encode()
            )
        ]
    )
    assert_outputs_safe(result)


# --- regressions found by the fuzzer above ----------------------------------------------------
@pytest.mark.parametrize("prefix", ["\x1b[31m", "prod", "x_", "31m", "token="])
def test_sweep_masks_tokens_glued_to_other_text(prefix: str) -> None:
    from mcpaudit.core.redaction import sweep

    assert CANARY not in sweep(prefix + CANARY)


def test_sweep_keeps_ordinary_words_readable() -> None:
    from mcpaudit.core.redaction import sweep

    text = "risk-assessment-framework-for-servers and task-management-dashboard-items"
    assert sweep(text) == text


def test_diagnostics_never_echo_secrets_or_control_characters() -> None:
    key = "\x1b[31m" + CANARY
    result = scan_sources(
        [SourceFile(".mcp.json", json.dumps({"mcpServers": {key: "not an object"}}).encode())]
    )
    diag = [d for d in result.diagnostics if d.code == "normalise.invalid_server_entry"]
    assert diag
    for d in diag:
        assert CANARY not in d.message and "\x1b" not in d.message
    assert_outputs_safe(result)
