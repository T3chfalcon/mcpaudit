"""Core building blocks: value classification, redaction, text safety,
scoring, registry, fingerprints, clock, limits, baseline."""

from __future__ import annotations

import math
from collections.abc import Iterable
from datetime import UTC, date, datetime

import pytest

from mcpaudit.baseline import BaselineError, parse_baseline
from mcpaudit.core.artifacts import (
    Artifact,
    ArtifactSet,
    ConfigValue,
    Document,
    ServerDefinition,
    ValueKind,
    classify_value,
    contains_reference,
)
from mcpaudit.core.clock import FixedClock, SystemClock, clock_from_env
from mcpaudit.core.enums import (
    AffectedType,
    ArtifactKind,
    Category,
    Confidence,
    Kind,
    Severity,
    Transport,
)
from mcpaudit.core.fingerprint import finding_fingerprint
from mcpaudit.core.limits import Limits
from mcpaudit.core.models import (
    AffectedComponent,
    Evidence,
    Finding,
    SourceLocation,
    SuppressionInfo,
)
from mcpaudit.core.redaction import (
    Redactor,
    collect_sensitive_literals,
    is_sensitive_key,
    mask_secret,
    sweep,
)
from mcpaudit.core.registry import RuleRegistrationError, RuleRegistry
from mcpaudit.core.rule import RawResult, Rule, RuleContext, RuleMeta, SeverityModifier
from mcpaudit.core.scoring import UnknownModifierError, resolve_severity, summarise
from mcpaudit.core.textsafe import escape_untrusted, safe_snippet

# Dummy canary values. None of these are real credentials.
GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
ANT = "sk-ant-" + "api03-DUMMYDUMMYDUMMYDUMMYDUMMY"
AWS = "AKIA" + "QQQQRRRRSSSSTTTT"

LOC = SourceLocation(file="f.json")


# -- value classification -----------------------------------------------------
@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("${TOKEN}", ValueKind.REFERENCE),
        ("${TOKEN:-x}", ValueKind.REFERENCE),
        ("${input:api-key}", ValueKind.REFERENCE),
        ("${env:HOME}", ValueKind.REFERENCE),
        ("$TOKEN", ValueKind.REFERENCE),
        ("%APPDATA%", ValueKind.REFERENCE),
        ("{{ secret }}", ValueKind.REFERENCE),
        ("", ValueKind.EMPTY),
        ("   ", ValueKind.EMPTY),
        ("Bearer ${TOKEN}", ValueKind.LITERAL),
        ("abc123", ValueKind.LITERAL),
        ("$", ValueKind.LITERAL),
        ("${}", ValueKind.LITERAL),
    ],
)
def test_classify_value(value: str, kind: ValueKind) -> None:
    assert classify_value(value) is kind


def test_contains_reference() -> None:
    assert contains_reference("Bearer ${TOKEN}")
    assert not contains_reference("Bearer abc")


def test_document_iter_strings_covers_keys_and_nested_values() -> None:
    doc = Document(
        path="x.json", format="json", text="", root={"a": {"b": ["v1", {"c": "v2"}]}, "n": 1}
    )
    items = list(doc.iter_strings())
    assert ("/a/b/0", "b", "v1") in items
    assert ("/a/b/1/c", "c", "v2") in items
    assert ("/a", None, "a") in items
    assert not any(v == 1 for _, _, v in items)


# -- redaction ------------------------------------------------------------------
def test_mask_keeps_only_public_prefix_and_length() -> None:
    assert mask_secret(GH) == f"ghp_****({len(GH)} chars)"
    assert mask_secret("hunter2hunter2") == "****(14 chars)"
    assert "A1b2" not in mask_secret(GH)


@pytest.mark.parametrize(
    "secret",
    [
        GH,
        ANT,
        AWS,
        "github_pat_" + "X" * 30,
        "glpat-" + "x" * 20,
        "xoxb-" + "1" * 20,
        "sk_live_" + "a" * 24,
        "AIza" + "b" * 35,
        "npm_" + "c" * 36,
        "hf_" + "d" * 34,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl",
    ],
)
def test_sweep_masks_known_formats(secret: str) -> None:
    out = sweep(f"value={secret} end")
    assert secret not in out
    assert "chars)" in out
    assert sweep(out) == out  # idempotent


def test_sweep_masks_pem_blocks() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf\n-----END RSA PRIVATE KEY-----"
    out = sweep(f"key: {pem} done")
    assert "MIIBOg" not in out and "PRIVATE KEY REDACTED" in out and out.endswith("done")


def test_sweep_masks_unterminated_pem() -> None:
    out = sweep("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg")
    assert "MIIEvQ" not in out


def test_sweep_bearer_and_userinfo() -> None:
    assert "abc123xyz789" not in sweep("Authorization: Bearer abc123xyz789")
    assert "Bearer ${TOKEN}" in sweep("Authorization: Bearer ${TOKEN}")
    assert "s3cretPass" not in sweep("postgres://admin:s3cretPass@db:5432/app")
    assert "postgres://admin:${DB_PASS}@db" in sweep("postgres://admin:${DB_PASS}@db")


def test_sweep_leaves_prose_alone() -> None:
    text = "Uses basic authentication and bearer authorization for requests."
    assert sweep(text) == text


def test_redactor_masks_known_values_everywhere() -> None:
    redactor = Redactor(["correct-horse-battery", "abc"])  # "abc" too short to mask safely
    out = redactor.redact("pw=correct-horse-battery; again correct-horse-battery; abc")
    assert "correct-horse-battery" not in out
    assert out.count("****(21 chars)") == 2
    assert out.endswith("abc")
    assert redactor.secret_count == 1


def test_overlapping_secrets_longest_first() -> None:
    redactor = Redactor(["secretvalue", "secretvalue-extended"])
    assert "extended" not in redactor.redact("x secretvalue-extended y")


@pytest.mark.parametrize(
    ("key", "sensitive"),
    [
        ("GITHUB_TOKEN", True),
        ("api_key", True),
        ("DB_PASSWORD", True),
        ("Authorization", True),
        ("X_AUTH", True),
        ("client_secret", True),
        ("author", False),
        ("PATH", False),
        ("PWD", False),
        ("session_timeout", False),
    ],
)
def test_sensitive_key_names(key: str, sensitive: bool) -> None:
    assert is_sensitive_key(key) is sensitive


def test_collect_sensitive_literals() -> None:
    loc = LOC
    server = ServerDefinition(
        name="s",
        client_format="generic",
        transport=Transport.STREAMABLE_HTTP,
        location=loc,
        env=(
            ("API_KEY", ConfigValue("literal-key-123", loc)),
            ("REF_TOKEN", ConfigValue("${X}", loc)),
            ("HOME", ConfigValue("/home/u", loc)),
        ),
        headers=(("Authorization", ConfigValue("Bearer tok3n-value-1", loc)),),
        url=ConfigValue("https://u:pa55word@h.example/mcp", loc),
    )
    doc = Document(path="d.json", format="json", text="", root={"password": "doc-pass-1"})
    found = collect_sensitive_literals(ArtifactSet((server, doc)))
    assert found == {
        "literal-key-123",
        "Bearer tok3n-value-1",
        "tok3n-value-1",
        "pa55word",
        "doc-pass-1",
    }


# -- text safety ------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "must_not_contain"),
    [
        ("\x1b[31mred\x1b[0m", "\x1b"),
        ("\x1b]8;;http://evil\x07link", "\x07"),
        ("a\u202eb", "\u202e"),
        ("zero\u200bwidth", "\u200b"),
        ("tag" + "".join(chr(0xE0000 + ord(c)) for c in "hi"), chr(0xE0068)),
        ("\x00nul", "\x00"),
        ("c1\x9bx", "\x9b"),
    ],
)
def test_escape_untrusted(raw: str, must_not_contain: str) -> None:
    out = escape_untrusted(raw)
    assert must_not_contain not in out
    assert "\\u{" in out


def test_escape_keeps_normal_unicode_and_newlines() -> None:
    assert escape_untrusted("héllo 😀\nline") == "héllo 😀\nline"
    assert safe_snippet("a\nb", 10) == "a\\u{000A}b"
    assert safe_snippet("x" * 50, 10) == "x" * 9 + "…"


# -- rules, registry, scoring -----------------------------------------------------
def make_meta(**overrides: object) -> RuleMeta:
    base: dict[str, object] = dict(
        id="MCP-CFG-900",
        title="Test rule",
        category=Category.CONFIGURATION,
        kind=Kind.FINDING,
        default_severity=Severity.MEDIUM,
        default_confidence=Confidence.HIGH,
        applies_to=frozenset({ArtifactKind.SERVER}),
        description="d",
        detection_logic="l",
        limitations="lim",
        impact="i",
        remediation="r",
        severity_modifiers=(
            SeverityModifier("worse", "worse case", Severity.CRITICAL),
            SeverityModifier("milder", "milder case", Severity.LOW),
        ),
    )
    base.update(overrides)
    return RuleMeta(**base)  # type: ignore[arg-type]


def make_rule(meta: RuleMeta) -> type[Rule]:
    class _R(Rule):
        def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
            return ()

    _R.meta = meta  # type: ignore[misc]
    return _R


def test_resolve_severity_default_and_modifiers() -> None:
    meta = make_meta()
    assert resolve_severity(meta, [])[0] is Severity.MEDIUM
    sev, why = resolve_severity(meta, ["milder", "worse"])
    assert sev is Severity.CRITICAL  # highest fired modifier wins (D-11)
    assert len(why) == 3
    assert resolve_severity(meta, ["milder"])[0] is Severity.LOW


def test_unknown_modifier_raises() -> None:
    with pytest.raises(UnknownModifierError):
        resolve_severity(make_meta(), ["nope"])


def test_indicator_capped_at_high() -> None:
    meta = make_meta(kind=Kind.INDICATOR, default_severity=Severity.HIGH)
    sev, why = resolve_severity(meta, ["worse"])
    assert sev is Severity.HIGH
    assert "capped" in why[-1]


def _finding(
    sev: Severity,
    kind: Kind = Kind.FINDING,
    conf: Confidence = Confidence.HIGH,
    suppressed: bool = False,
) -> Finding:
    return Finding(
        id="MCPA-0000000000000000",
        rule_id="MCP-CFG-900",
        title="t",
        description="d",
        kind=kind,
        severity=sev,
        severity_rationale=[],
        confidence=conf,
        evidence=Evidence(summary="s"),
        location=LOC,
        affected=AffectedComponent(type=AffectedType.SERVER, name="s"),
        impact="i",
        remediation="r",
        references=[],
        cwe=[],
        detected_at=datetime(2026, 1, 1, tzinfo=UTC),
        suppressed=SuppressionInfo(justification="ok") if suppressed else None,
    )


def test_summarise_matches_published_formula() -> None:
    assert summarise([]).risk_score == 0 and summarise([]).risk_rating == "none"
    assert summarise([_finding(Severity.CRITICAL)]).risk_score == 33
    assert summarise([_finding(Severity.HIGH)] * 3).risk_score == 51
    big = summarise([_finding(Severity.CRITICAL)] * 50)
    assert big.risk_score == 100
    assert big.points == 500.0
    assert round(100 * (1 - math.exp(-6 / 25))) == summarise([_finding(Severity.HIGH)]).risk_score


def test_summarise_indicators_observations_and_suppression() -> None:
    s = summarise(
        [
            _finding(Severity.HIGH, Kind.INDICATOR, Confidence.LOW),
            _finding(Severity.MEDIUM, Kind.INDICATOR, Confidence.MEDIUM),
            _finding(Severity.LOW, Kind.OBSERVATION),
            _finding(Severity.CRITICAL, suppressed=True),
        ]
    )
    assert s.points == round(6 * 0.2 + 3 * 0.4, 4)
    assert s.risk_rating == "medium"  # low-confidence indicator does not set the rating
    assert s.suppressed == 1
    assert s.counts.critical == 0 and s.counts.high == 1
    assert s.counts_by_kind == {"finding": 0, "indicator": 2, "observation": 1}


def test_registry_validation() -> None:
    reg = RuleRegistry()
    reg.register(make_rule(make_meta()))
    with pytest.raises(RuleRegistrationError, match="duplicate"):
        reg.register(make_rule(make_meta()))
    with pytest.raises(RuleRegistrationError, match="invalid rule id"):
        reg.register(make_rule(make_meta(id="CFG-1")))
    with pytest.raises(RuleRegistrationError, match="category"):
        reg.register(make_rule(make_meta(id="MCP-SEC-901")))
    with pytest.raises(RuleRegistrationError, match="limitations"):
        reg.register(make_rule(make_meta(id="MCP-CFG-902", limitations="  ")))
    with pytest.raises(RuleRegistrationError, match="D-10"):
        reg.register(
            make_rule(
                make_meta(id="MCP-CFG-903", kind=Kind.INDICATOR, default_severity=Severity.CRITICAL)
            )
        )
    with pytest.raises(RuleRegistrationError, match="modifier"):
        reg.register(
            make_rule(
                make_meta(
                    id="MCP-CFG-904",
                    severity_modifiers=(
                        SeverityModifier("a", "x", Severity.LOW),
                        SeverityModifier("a", "y", Severity.HIGH),
                    ),
                )
            )
        )


def test_registry_select() -> None:
    reg = RuleRegistry(
        [make_rule(make_meta(id=i)) for i in ("MCP-CFG-001", "MCP-CFG-002")]
        + [make_rule(make_meta(id="MCP-SEC-001", category=Category.SECRETS))]
    )
    assert [r.meta.id for r in reg.select(["MCP-CFG"])] == ["MCP-CFG-001", "MCP-CFG-002"]
    assert [r.meta.id for r in reg.select(None, ["MCP-CFG-001"])] == ["MCP-CFG-002", "MCP-SEC-001"]
    assert [r.meta.id for r in reg.select(["MCP-SEC-001"])] == ["MCP-SEC-001"]


def test_transport_filter() -> None:
    meta = make_meta(transports=frozenset({Transport.STREAMABLE_HTTP, Transport.SSE}))
    rule = make_rule(meta)()
    stdio = ServerDefinition(name="a", client_format="g", transport=Transport.STDIO, location=LOC)
    http = ServerDefinition(
        name="b", client_format="g", transport=Transport.STREAMABLE_HTTP, location=LOC
    )
    assert not rule.applies(stdio)
    assert rule.applies(http)


# -- fingerprint, clock, limits ---------------------------------------------------
def test_fingerprint_stable_and_sensitive_to_location() -> None:
    a = finding_fingerprint("MCP-CFG-001", "a.json", "/x", AffectedType.SERVER, "s")
    assert a == finding_fingerprint("MCP-CFG-001", "a.json", "/x", AffectedType.SERVER, "s")
    assert a != finding_fingerprint("MCP-CFG-001", "a.json", "/y", AffectedType.SERVER, "s")
    assert a.startswith("MCPA-") and len(a) == 21


def test_clock_from_env() -> None:
    assert isinstance(clock_from_env({}), SystemClock)
    fixed = clock_from_env({"SOURCE_DATE_EPOCH": "1700000000"})
    assert fixed.now() == datetime(2023, 11, 14, 22, 13, 20, tzinfo=UTC)
    with pytest.raises(ValueError, match="SOURCE_DATE_EPOCH"):
        clock_from_env({"SOURCE_DATE_EPOCH": "yesterday"})
    with pytest.raises(ValueError, match="timezone"):
        FixedClock(datetime(2026, 1, 1))


def test_limits_validation() -> None:
    Limits(max_file_bytes=1)
    with pytest.raises(ValueError, match="hard cap"):
        Limits(max_file_bytes=10**12)
    with pytest.raises(ValueError, match="positive"):
        Limits(max_files=0)


# -- baseline -----------------------------------------------------------------------
def test_baseline_parse_and_expiry() -> None:
    b = parse_baseline(
        '{"version": 1, "suppressions": ['
        '{"id": "MCPA-0123456789abcdef", "justification": "accepted", "expires": "2026-06-30"},'
        '{"id": "MCPA-fedcba9876543210", "justification": "permanent"}]}'
    )
    assert b.lookup("MCPA-0123456789abcdef", date(2026, 1, 1))[0] is not None
    assert b.lookup("MCPA-0123456789abcdef", date(2026, 7, 1)) == (None, True)
    assert b.lookup("MCPA-fedcba9876543210", date(2030, 1, 1))[0] is not None
    assert b.lookup("MCPA-1111111111111111", date(2026, 1, 1)) == (None, False)


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        '{"version": 2, "suppressions": []}',
        '{"version": 1}',
        '{"version": 1, "suppressions": [{"id": "bad", "justification": "x"}]}',
        '{"version": 1, "suppressions": [{"id": "MCPA-0123456789abcdef", "justification": " "}]}',
        '{"version": 1, "suppressions": [{"id": "MCPA-0123456789abcdef", "justification": "x", "expires": "soon"}]}',
        "not json",
    ],
)
def test_baseline_rejects_invalid(text: str) -> None:
    with pytest.raises(BaselineError):
        parse_baseline(text)
