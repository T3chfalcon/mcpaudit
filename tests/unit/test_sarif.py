from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from tests.rules.helpers import gh_token, mcp, stdio

from mcpaudit.baseline import Baseline
from mcpaudit.core.clock import FixedClock
from mcpaudit.core.models import SuppressionInfo
from mcpaudit.engine import Engine, ScanRequest
from mcpaudit.reporting import RENDERERS

LIB = Path(__file__).parents[1] / "fixtures" / "library"
CLOCK = FixedClock(datetime(2026, 12, 1, tzinfo=UTC))


def sarif(path: Path, **kw: object) -> dict:  # type: ignore[type-arg]
    result = Engine(clock=CLOCK).scan(ScanRequest(path, scan_id="sarif-1", **kw))  # type: ignore[arg-type]
    return json.loads(RENDERERS["sarif"](result))


def test_structure_and_levels() -> None:
    doc = sarif(LIB / "suspicious")
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert ids == sorted(ids) and len(ids) == len(set(ids))
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        assert res["partialFingerprints"]["mcpauditFindingId/v1"].startswith("MCPA-")
    crit = next(r for r in run["results"] if r["properties"]["severity"] == "critical")
    assert crit["level"] == "error"
    assert crit["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == ".mcp.json"
    assert crit["locations"][0]["physicalLocation"]["region"]["startLine"] > 0
    assert any("heuristic indicator" in r["message"]["text"] for r in run["results"])
    assert all("security-severity" in r["properties"] for r in rules)


def test_skipped_checks_are_notifications_not_passes() -> None:
    run = sarif(LIB / "clean")["runs"][0]
    notes = [n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert any("MCP-DEP-001 skipped" in n for n in notes)
    assert run["invocations"][0]["executionSuccessful"] is True


def test_suppressions_and_redaction(tmp_path: Path) -> None:
    token = gh_token("sarif")
    (tmp_path / ".mcp.json").write_text(mcp({"s": stdio("sudo", "x", env={"GITHUB_TOKEN": token})}))
    first = Engine(clock=CLOCK).scan(ScanRequest(tmp_path, scan_id="s"))
    fid = next(f.id for f in first.findings if f.rule_id == "MCP-CFG-003")
    doc = sarif(tmp_path, baseline=Baseline({fid: SuppressionInfo(justification="accepted")}))
    text = json.dumps(doc)
    assert token not in text
    sup = next(r for r in doc["runs"][0]["results"] if r["ruleId"] == "MCP-CFG-003")
    assert sup["suppressions"] == [{"kind": "external", "justification": "accepted"}]


def test_deterministic() -> None:
    result = Engine(clock=CLOCK).scan(ScanRequest(LIB / "suspicious", scan_id="d"))
    assert RENDERERS["sarif"](result) == RENDERERS["sarif"](result)
