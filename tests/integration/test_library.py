"""Full-ruleset tests against the fixture library.

clean/       realistic, well-configured setups, including benign text that contains
             trap words (silently, previous, ignore, API key). False-positive test.
suspicious/  a deliberately weak setup. Detection-breadth test.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from tests.rules import cases_sec
from tests.rules.helpers import gh_token

from mcpaudit.core.clock import FixedClock
from mcpaudit.core.enums import CheckStatus, Severity
from mcpaudit.engine import Engine, ScanRequest

LIB = Path(__file__).parents[1] / "fixtures" / "library"

# Every result the clean corpus may produce, with the reason it is acceptable.
CLEAN_ALLOWED = {
    ("MCP-CFG-001", "windows-wrapper"): "cmd /c npx wrapper is reported at Low by design",
    ("MCP-TRN-001", "local-dev"): "plaintext to localhost is Informational by design",
}


def test_clean_corpus_has_no_unexpected_results(clock: FixedClock) -> None:
    result = Engine(clock=clock).scan(ScanRequest(LIB / "clean"))
    assert not [d for d in result.diagnostics if d.code.startswith(("parse.", "decode."))]
    assert not [c for c in result.checks if c.status is CheckStatus.ERROR]
    unexpected = [
        (f.rule_id, f.affected.name, f.severity.value, f.evidence.summary)
        for f in result.findings
        if (f.rule_id, f.affected.name) not in CLEAN_ALLOWED
    ]
    assert unexpected == []
    assert all(f.severity.rank <= Severity.LOW.rank for f in result.findings)
    assert len(result.inventory.servers) == 7  # recognised, not just ignored
    assert result.inventory.tools == 3


def test_suspicious_corpus_detection_breadth(clock: FixedClock) -> None:
    result = Engine(clock=clock).scan(ScanRequest(LIB / "suspicious"))
    found = {f.rule_id for f in result.findings}
    expected = {
        # The first "helper" (curl | sh) is shadowed by a duplicate key: CFG-012 reports the
        # duplicate and the surviving definition is caught by CFG-014.
        "MCP-CFG-012",
        "MCP-CFG-014",
        "MCP-CFG-006",
        "MCP-CFG-016",
        "MCP-CFG-004",
        "MCP-CFG-005",
        "MCP-CFG-010",
        "MCP-CFG-011",
        "MCP-DEP-002",
        "MCP-DEP-003",
        "MCP-DEP-004",
        "MCP-DEP-005",
        "MCP-TRN-001",
        "MCP-TRN-003",
        "MCP-TRN-005",
        "MCP-INJ-001",
        "MCP-INJ-002",
        "MCP-INJ-005",
        "MCP-INJ-006",
        "MCP-TOOL-001",
        "MCP-TOOL-002",
        "MCP-TOOL-004",
    }
    assert expected - found == set()
    assert result.summary.risk_rating == "critical"
    assert result.summary.risk_score > 90


def test_dep001_is_skipped_not_silent_without_database(clock: FixedClock) -> None:
    result = Engine(clock=clock).scan(ScanRequest(LIB / "clean"))
    dep = [c for c in result.checks if c.rule_id == "MCP-DEP-001"]
    assert dep and all(c.status is CheckStatus.SKIPPED for c in dep)
    assert result.vulndb is not None and result.vulndb.available is False


def test_no_fake_secret_survives_full_ruleset(tmp_path: Path, clock: FixedClock) -> None:
    """Every secret from the SEC cases, scanned by all rules at once, must be masked
    in the serialised result (THREAT_MODEL T-06)."""
    secrets: set[str] = set()
    for i, case in enumerate(cases_sec.CASES):
        if case.polarity != "positive":
            continue
        for rel, content in case.files.items():
            path = tmp_path / f"case{i}" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            secrets.update(re.findall(r"[A-Za-z0-9+/_\-]{20,}", content))
    extra = gh_token("args-canary")
    (tmp_path / "args.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "s": {
                        "command": "bash",
                        "args": ["-c", f"srv --token {extra} | tee"],
                        "env": {"PASSWORD": "Corr3ct-Horse-Battery"},
                    }
                }
            }
        )
    )
    result = Engine(clock=clock).scan(ScanRequest(tmp_path))
    dumped = result.model_dump_json()
    assert extra not in dumped
    assert "Corr3ct-Horse-Battery" not in dumped
    secrets = {s for s in secrets if not re.fullmatch(r"[A-Z_]+", s)}  # env var names, not values
    leaked = sorted(s for s in secrets if s in dumped)
    assert leaked == []
