"""Data-driven positive/negative tests for every built-in rule (FR-DET-07).

Each case runs the full engine with only the rule under test, on files
written to a temporary directory.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcpaudit.core.clock import FixedClock
from mcpaudit.core.enums import CheckStatus
from mcpaudit.core.fingerprint import tool_key
from mcpaudit.core.registry import RuleRegistry
from mcpaudit.engine import Engine, ScanRequest
from mcpaudit.rules import builtin_registry
from mcpaudit.vulndb.store import OsvStore, build_store
from tests.rules import cases_cfg, cases_dep, cases_sec, cases_tool_inj, cases_trn_auth
from tests.rules.helpers import Case

ALL_CASES: list[Case] = (
    cases_cfg.CASES
    + cases_sec.CASES
    + cases_tool_inj.CASES
    + cases_dep.CASES
    + cases_trn_auth.CASES
)
OSV_FIXTURES = Path(__file__).parents[1] / "fixtures" / "osv"
CLOCK = FixedClock(datetime(2026, 12, 1, tzinfo=UTC))


@pytest.fixture(scope="session")
def osv_store(tmp_path_factory: pytest.TempPathFactory) -> OsvStore:
    out = tmp_path_factory.mktemp("osv")
    records = [json.loads(p.read_text()) for p in sorted(OSV_FIXTURES.glob("*.json"))]
    snapshot = datetime(2026, 11, 30, tzinfo=UTC)
    for eco in ("npm", "pypi"):
        build_store(records, eco, out, source="test fixture", snapshot_at=snapshot)
    return OsvStore(out)


def run_case(case: Case, tmp_path: Path, store: OsvStore | None):  # type: ignore[no-untyped-def]
    for rel, content in case.files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    rule = builtin_registry().get(case.rule)
    assert rule is not None, f"unknown rule {case.rule}"
    engine = Engine(
        registry=RuleRegistry([rule]), clock=CLOCK, vulndb=store if case.vulndb else None
    )
    previous = None
    if case.before is not None:
        earlier_dir = tmp_path.parent / f"{tmp_path.name}-before"
        for rel, content in case.before.items():
            path = earlier_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        earlier = engine.scan(ScanRequest(earlier_dir, scan_id="earlier"))
        previous = {
            tool_key(f.server, f.tool): f.sha256 for f in earlier.inventory.tool_fingerprints
        }
    return engine.scan(
        ScanRequest(
            tmp_path,
            scan_id="test",
            previous_tools=previous,
            previous_scan_id="earlier" if previous is not None else None,
        )
    )


@pytest.mark.parametrize("case", ALL_CASES, ids=lambda c: c.id)
def test_rule_case(case: Case, tmp_path: Path, osv_store: OsvStore) -> None:
    result = run_case(case, tmp_path, osv_store)
    parse_problems = [d for d in result.diagnostics if d.code.startswith(("parse.", "decode."))]
    assert parse_problems == [], "case files must be valid"
    checks = [c for c in result.checks if c.rule_id == case.rule]
    assert not [c for c in checks if c.status is CheckStatus.ERROR], checks
    findings = [f for f in result.findings if f.rule_id == case.rule]

    if case.expect_status:
        assert findings == []
        assert {c.status.value for c in checks} == {case.expect_status}, checks
        return
    if case.polarity == "negative":
        assert findings == [], [(f.evidence.summary, f.location) for f in findings]
        return
    assert findings, f"expected at least one {case.rule} result"
    if case.count is not None:
        assert len(findings) == case.count, [f.evidence.summary for f in findings]
    for f in findings:
        if case.severity:
            assert f.severity.value == case.severity, f.severity_rationale
        if case.confidence:
            assert f.confidence.value == case.confidence
        if case.modifier:
            assert any(f"modifier '{case.modifier}'" in r for r in f.severity_rationale), (
                f.severity_rationale
            )


def test_every_rule_has_positive_and_negative_cases() -> None:
    covered: dict[str, set[str]] = {}
    for case in ALL_CASES:
        covered.setdefault(case.rule, set()).add(case.polarity)
    missing = {
        rule_id: {"positive", "negative"} - covered.get(rule_id, set())
        for rule_id in builtin_registry().ids()
        if {"positive", "negative"} - covered.get(rule_id, set())
    }
    assert missing == {}


def test_case_ids_unique() -> None:
    ids = [c.id for c in ALL_CASES]
    assert len(ids) == len(set(ids))


def test_every_rule_documents_limitations_and_remediation() -> None:
    for rule in builtin_registry():
        m = rule.meta
        assert len(m.limitations) >= 30, m.id
        assert len(m.remediation) >= 20, m.id
        assert m.cwe, m.id
