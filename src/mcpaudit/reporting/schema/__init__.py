"""Published JSON Schema of the JSON report format (generated from the result model)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcpaudit.core.models import REPORT_SCHEMA_VERSION, ScanResult

SCHEMA_PATH = Path(__file__).parent / "report.schema.json"


def report_schema() -> dict[str, Any]:
    schema = ScanResult.model_json_schema(mode="serialization")
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "MCPAudit JSON report"
    schema["description"] = (
        f"MCPAudit scan result, report schema version {REPORT_SCHEMA_VERSION}. "
        "Evidence is redacted; secrets never appear in reports."
    )
    return schema
