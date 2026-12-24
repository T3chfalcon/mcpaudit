from __future__ import annotations

from pathlib import Path

from mcpaudit.rules import builtin_registry
from mcpaudit.rules.catalogue import render_markdown
from tests.rules.catalogue_data import PLANNED, rule_test_counts

DOC = Path(__file__).parents[2] / "docs" / "DETECTION_RULES.md"


def test_detection_rules_doc_is_up_to_date() -> None:
    expected = render_markdown(builtin_registry(), rule_test_counts(), PLANNED)
    assert DOC.read_text(encoding="utf-8") == expected, (
        "run: uv run python scripts/gen_rule_docs.py"
    )


def test_planned_rules_are_not_registered() -> None:
    registered = set(builtin_registry().ids())
    assert not registered & {rid for rid, _ in PLANNED}
