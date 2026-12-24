"""Inputs for the generated rule catalogue: per-rule test counts and planned rules."""

from __future__ import annotations

from collections import Counter

from tests.rules import cases_cfg, cases_dep, cases_sec, cases_tool_inj, cases_trn_auth

PLANNED: list[tuple[str, str]] = [
    ("MCP-CFG-009", "Relative or traversing executable path"),
    ("MCP-CFG-013", "Same server name defined in multiple configs"),
    ("MCP-CFG-015", "Debugger / inspector exposed"),
    ("MCP-TOOL-005", "Raw query / code execution parameter"),
    ("MCP-TOOL-006", "Missing or permissive input schema"),
    ("MCP-TOOL-008", "Sensitive data access capability"),
    ("MCP-TOOL-010", "Tool definition changed since baseline (needs scan history, Phase 5)"),
    ("MCP-AUTH-004", "Protected resource metadata missing or invalid (needs live mode)"),
    ("MCP-AUTH-007", "Broad OAuth scope requested"),
]


def rule_test_counts() -> dict[str, tuple[int, int]]:
    cases = (
        cases_cfg.CASES
        + cases_sec.CASES
        + cases_tool_inj.CASES
        + cases_dep.CASES
        + cases_trn_auth.CASES
    )
    pos = Counter(c.rule for c in cases if c.polarity == "positive")
    neg = Counter(c.rule for c in cases if c.polarity == "negative")
    return {rule: (pos[rule], neg[rule]) for rule in set(pos) | set(neg)}
