"""End-to-end engine behaviour with test-only rules.

Production rules arrive in Phase 3; these tests pin down the pipeline
contract they will rely on: containment, redaction, determinism, baselines.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path

import pytest

from mcpaudit.baseline import Baseline
from mcpaudit.core.artifacts import Artifact, ArtifactSet, Document, ServerDefinition
from mcpaudit.core.clock import FixedClock
from mcpaudit.core.enums import (
    AffectedType,
    ArtifactKind,
    Category,
    CheckStatus,
    Confidence,
    Kind,
    ScanMode,
    Severity,
    Transport,
)
from mcpaudit.core.limits import Limits
from mcpaudit.core.models import SuppressionInfo
from mcpaudit.core.registry import RuleRegistry
from mcpaudit.core.rule import RawEvidence, RawResult, Rule, RuleContext, RuleMeta, SkipCheck
from mcpaudit.engine import Engine, ScanRequest, UnsupportedModeError
from mcpaudit.ingest.discovery import SourceFile

CANARY = "ghp_" + "CANARYcanaryCANARYcanaryCANARYcanary"  # dummy, not a real token
TOKEN = re.compile(r"ghp_[A-Za-z0-9]{36}")
CANARY_ENV = "env-canary-value-7f3a"  # literal under a sensitive name, never flagged by a rule


def meta(rule_id: str, applies: ArtifactKind, **kw: object) -> RuleMeta:
    base: dict[str, object] = dict(
        id=rule_id,
        title=f"title {rule_id}",
        category=Category(rule_id.split("-")[1]),
        kind=Kind.FINDING,
        default_severity=Severity.HIGH,
        default_confidence=Confidence.HIGH,
        applies_to=frozenset({applies}),
        description="desc",
        detection_logic="logic",
        limitations="limits",
        impact="impact",
        remediation="fix",
    )
    base.update(kw)
    return RuleMeta(**base)  # type: ignore[arg-type]


class EchoCommandRule(Rule):
    """Reports every stdio server's full command line, leaking env on purpose."""

    meta = meta("MCP-CFG-901", ArtifactKind.SERVER, transports=frozenset({Transport.STDIO}))

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        assert isinstance(artifact, ServerDefinition)
        cmd = " ".join(
            [artifact.command.value if artifact.command else "", *(a.value for a in artifact.args)]
        )
        env = " ".join(f"{k}={v.value}" for k, v in artifact.env)
        yield RawResult(
            location=artifact.location,
            affected_type=AffectedType.SERVER,
            affected_name=artifact.name,
            evidence=RawEvidence(
                summary=f"runs {cmd}", snippet=f"{cmd} {env}", context=(("env", env),)
            ),
        )


class SecretRule(Rule):
    meta = meta("MCP-SEC-901", ArtifactKind.DOCUMENT, severity_modifiers=())

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        assert isinstance(artifact, Document)
        for ptr, _key, value in artifact.iter_strings():
            m = TOKEN.search(value)
            if m:
                yield RawResult(
                    location=artifact.location(ptr),
                    affected_type=AffectedType.FILE,
                    affected_name=artifact.path,
                    evidence=RawEvidence(
                        summary=f"token {m.group(0)} found",
                        snippet=value,
                        matched_secret=m.group(0),
                    ),
                )


class BrokenRule(Rule):
    meta = meta("MCP-CFG-902", ArtifactKind.SERVER)

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        raise ZeroDivisionError("bug in rule " + CANARY)


class SkippingRule(Rule):
    meta = meta("MCP-DEP-901", ArtifactKind.SERVER)

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        raise SkipCheck("vulnerability database not available")


class NeverAppliesRule(Rule):
    meta = meta("MCP-AUTH-901", ArtifactKind.OAUTH_METADATA)

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        return ()


class FloodRule(Rule):
    meta = meta(
        "MCP-TOOL-901",
        ArtifactKind.ARTIFACT_SET,
        kind=Kind.INDICATOR,
        default_confidence=Confidence.LOW,
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        assert isinstance(artifact, ArtifactSet)
        for i in range(10_000):
            yield RawResult(
                location=artifact_loc(),
                affected_type=AffectedType.CLIENT,
                affected_name="all",
                discriminator=str(i),
                evidence=RawEvidence(summary="x"),
            )


class BadModifierRule(Rule):
    meta = meta("MCP-TRN-901", ArtifactKind.SERVER)

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        assert isinstance(artifact, ServerDefinition)
        yield RawResult(
            location=artifact.location,
            affected_type=AffectedType.SERVER,
            affected_name=artifact.name,
            evidence=RawEvidence(summary="x"),
            modifiers=("undeclared",),
        )


def artifact_loc():  # type: ignore[no-untyped-def]
    from mcpaudit.core.models import SourceLocation

    return SourceLocation(file="", pointer="")


ALL_RULES = [
    EchoCommandRule,
    SecretRule,
    BrokenRule,
    SkippingRule,
    NeverAppliesRule,
    FloodRule,
    BadModifierRule,
]

CONFIG = {
    "mcpServers": {
        "local": {
            "command": "node",
            "args": ["server.js", f"--token={CANARY}"],
            "env": {"API_KEY": CANARY_ENV},
        },
        "remote": {"url": "https://mcp.example.com/mcp"},
    }
}


@pytest.fixture
def project(write) -> Path:  # type: ignore[no-untyped-def]
    path: Path = write(".mcp.json", json.dumps(CONFIG, indent=2))
    write("broken.json", '{"mcpServers": ')
    return path.parent


def engine(clock: FixedClock, rules: list[type[Rule]] | None = None) -> Engine:
    return Engine(registry=RuleRegistry(rules or ALL_RULES), clock=clock)


def test_pipeline_statuses_and_containment(project: Path, clock: FixedClock) -> None:
    result = engine(clock).scan(
        ScanRequest(project, limits=Limits(max_results_per_rule_artifact=50))
    )
    status = {(c.rule_id, c.target.split("@")[0]): c for c in result.checks}
    assert status[("MCP-CFG-901", "server:local")].status is CheckStatus.FAILED
    assert ("MCP-CFG-901", "server:remote") not in status  # stdio-only rule skipped http server
    broken = status[("MCP-CFG-902", "server:local")]
    assert broken.status is CheckStatus.ERROR and broken.reason == "rule raised ZeroDivisionError"
    assert status[("MCP-DEP-901", "server:local")].status is CheckStatus.SKIPPED
    assert status[("MCP-AUTH-901", "*")].status is CheckStatus.NOT_APPLICABLE
    assert status[("MCP-TRN-901", "server:local")].status is CheckStatus.ERROR
    assert len([f for f in result.findings if f.rule_id == "MCP-TOOL-901"]) == 50
    codes = {d.code for d in result.diagnostics}
    assert {"parse.invalid_json", "limit.results_per_rule"} <= codes
    assert result.inventory.files_examined == 2 and result.inventory.files_parsed == 1
    assert [s.name for s in result.inventory.servers] == ["local", "remote"]


def test_no_secret_reaches_any_output(project: Path, clock: FixedClock) -> None:
    result = engine(clock).scan(ScanRequest(project))
    dumped = result.model_dump_json()
    assert CANARY not in dumped
    assert CANARY_ENV not in dumped  # masked via sensitive-name collection, not a rule
    secret_finding = next(f for f in result.findings if f.rule_id == "MCP-SEC-901")
    assert secret_finding.evidence.matched == f"ghp_****({len(CANARY)} chars)"
    assert secret_finding.location.line == 7


def test_findings_sorted_and_scored(project: Path, clock: FixedClock) -> None:
    result = engine(clock, [EchoCommandRule, SecretRule]).scan(ScanRequest(project))
    assert [f.severity for f in result.findings] == sorted(
        (f.severity for f in result.findings), key=lambda s: -s.rank
    )
    assert result.summary.counts.high == len(result.findings) == 2
    assert result.summary.risk_rating == "high"
    assert all(f.detected_at == clock.now() for f in result.findings)


def test_reproducible_output(project: Path, clock: FixedClock) -> None:
    req = ScanRequest(project, scan_id="fixed-id")
    a = engine(clock).scan(req).model_dump_json()
    b = engine(clock).scan(req).model_dump_json()
    assert a == b


def test_finding_ids_stable_across_runs_and_scan_ids(project: Path, clock: FixedClock) -> None:
    a = engine(clock).scan(ScanRequest(project))
    b = engine(clock).scan(ScanRequest(project))
    assert a.scan_id != b.scan_id
    assert [f.id for f in a.findings] == [f.id for f in b.findings]


def test_baseline_suppression_and_expiry(project: Path, clock: FixedClock) -> None:
    first = engine(clock, [SecretRule]).scan(ScanRequest(project))
    fid = first.findings[0].id
    keep = Baseline({fid: SuppressionInfo(justification="test token in fixture")})
    suppressed = engine(clock, [SecretRule]).scan(ScanRequest(project, baseline=keep))
    assert suppressed.findings[0].suppressed is not None
    assert suppressed.summary.suppressed == 1 and suppressed.summary.risk_score == 0
    expired = Baseline({fid: SuppressionInfo(justification="old", expires="2020-01-01")})
    result = engine(clock, [SecretRule]).scan(ScanRequest(project, baseline=expired))
    assert result.findings[0].suppressed is None
    assert "baseline.expired" in {d.code for d in result.diagnostics}


def test_rule_selection(project: Path, clock: FixedClock) -> None:
    result = engine(clock).scan(ScanRequest(project, include_rules=["MCP-SEC"]))
    assert result.rules_executed == ["MCP-SEC-901"]


def test_untrusted_names_are_escaped(write, clock: FixedClock) -> None:  # type: ignore[no-untyped-def]
    evil = "srv\x1b[2J\u202e"
    path = write("m.json", json.dumps({"mcpServers": {evil: {"command": "node"}}}))
    result = engine(clock, [EchoCommandRule]).scan(ScanRequest(path.parent))
    dumped = result.model_dump_json()
    assert "\\u001b" not in dumped.lower()  # JSON would encode a raw ESC as \u001b
    assert "\x1b" not in result.findings[0].affected.name
    assert "\u202e" not in result.inventory.servers[0].name


def test_scan_sources_in_memory(clock: FixedClock) -> None:
    files = [SourceFile(".mcp.json", json.dumps(CONFIG).encode())]
    result = engine(clock, [SecretRule]).scan_sources(ScanRequest("upload"), files, "upload")
    assert result.project_id == "upload"
    assert len(result.findings) == 1


def test_missing_target(tmp_path: Path, clock: FixedClock) -> None:
    result = engine(clock, [EchoCommandRule]).scan(ScanRequest(tmp_path / "missing"))
    assert [d.code for d in result.diagnostics] == ["io.root_missing"]


@pytest.mark.parametrize("mode", [ScanMode.LIVE, ScanMode.ADVANCED])
def test_unimplemented_modes_refuse(mode: ScanMode, tmp_path: Path, clock: FixedClock) -> None:
    with pytest.raises(UnsupportedModeError):
        engine(clock).scan(ScanRequest(tmp_path, mode=mode))


def test_fixture_tree_scans_without_crashing(clock: FixedClock) -> None:
    root = Path(__file__).parents[1] / "fixtures"
    result = engine(clock).scan(ScanRequest(root))
    assert result.inventory.files_parsed >= 15
    bad = {d.file for d in result.diagnostics if d.code.startswith(("parse.", "decode.", "limit."))}
    assert {
        "malformed/bad.json",
        "malformed/truncated.json",
        "malformed/utf16.json",
        "malformed/bad.toml",
        "malformed/deep.json",
    } <= bad
