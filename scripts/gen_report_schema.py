"""Regenerate the published JSON Schema for JSON reports.

Usage: uv run python scripts/gen_report_schema.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mcpaudit.reporting.schema import SCHEMA_PATH, report_schema  # noqa: E402

text = json.dumps(report_schema(), indent=2, sort_keys=True) + "\n"
SCHEMA_PATH.write_text(text, encoding="utf-8")
print(f"wrote {SCHEMA_PATH.relative_to(ROOT)}")
