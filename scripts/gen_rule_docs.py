"""Regenerate docs/DETECTION_RULES.md from rule metadata and the test case tables.

Usage: uv run python scripts/gen_rule_docs.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.rules.catalogue_data import PLANNED, rule_test_counts  # noqa: E402

from mcpaudit.rules import builtin_registry  # noqa: E402
from mcpaudit.rules.catalogue import render_markdown  # noqa: E402


def main() -> None:
    text = render_markdown(builtin_registry(), rule_test_counts(), PLANNED)
    (ROOT / "docs" / "DETECTION_RULES.md").write_text(text, encoding="utf-8")
    print(f"wrote docs/DETECTION_RULES.md ({len(builtin_registry())} rules)")


if __name__ == "__main__":
    main()
