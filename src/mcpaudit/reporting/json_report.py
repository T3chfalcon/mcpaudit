"""JSON report: the ScanResult schema, serialised deterministically.

The output can be loaded back with `load_json_report` (pydantic validation,
no unsafe deserialisation) to re-render other formats.
"""

from __future__ import annotations

import json

from mcpaudit.core.models import ScanResult
from mcpaudit.reporting.common import sweep_all

MAX_REPORT_BYTES = 64 * 1024 * 1024


def render_json(result: ScanResult) -> str:
    data = sweep_all(result.model_dump(mode="json"))
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


class ReportLoadError(ValueError):
    pass


def load_json_report(text: str) -> ScanResult:
    if len(text) > MAX_REPORT_BYTES:
        raise ReportLoadError("report file is too large")
    try:
        return ScanResult.model_validate_json(text)
    except ValueError:  # pydantic.ValidationError subclasses ValueError; inputs are hidden
        raise ReportLoadError("file is not a valid MCPAudit JSON report") from None
