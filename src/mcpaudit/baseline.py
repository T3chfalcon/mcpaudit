"""Suppression baselines (FR-DET-08, THREAT_MODEL T-15).

A baseline is never loaded automatically from the scanned tree; callers must
pass it explicitly. Every suppression needs a justification.

Format:
  {"version": 1,
   "suppressions": [{"id": "MCPA-…", "justification": "…", "expires": "2027-06-30"}]}
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from mcpaudit.core.models import SuppressionInfo
from mcpaudit.ingest.discovery import read_regular_file
from mcpaudit.ingest.jsonparse import JsonParseError, parse_json

_ID = re.compile(r"^MCPA-[0-9a-f]{16}$")
MAX_BASELINE_BYTES = 2 * 1024 * 1024


class BaselineError(ValueError):
    pass


@dataclass(frozen=True)
class Baseline:
    entries: dict[str, SuppressionInfo] = field(default_factory=dict)

    def lookup(self, finding_id: str, today: date) -> tuple[SuppressionInfo | None, bool]:
        """Return (suppression, expired)."""
        info = self.entries.get(finding_id)
        if info is None:
            return None, False
        if info.expires is not None and date.fromisoformat(info.expires) < today:
            return None, True
        return info, False


def parse_baseline(text: str) -> Baseline:
    try:
        root = parse_json(text, allow_jsonc=False).value
    except JsonParseError as exc:
        raise BaselineError(f"baseline is not valid JSON ({exc.message})") from None
    if not isinstance(root, dict) or root.get("version") != 1:
        raise BaselineError('baseline must be an object with "version": 1')
    items = root.get("suppressions")
    if not isinstance(items, list):
        raise BaselineError("baseline 'suppressions' must be a list")
    entries: dict[str, SuppressionInfo] = {}
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise BaselineError(f"suppression {i} must be an object")
        fid, why, expires = item.get("id"), item.get("justification"), item.get("expires")
        if not isinstance(fid, str) or not _ID.match(fid):
            raise BaselineError(f"suppression {i} has an invalid finding id")
        if not isinstance(why, str) or not why.strip():
            raise BaselineError(f"suppression {i} needs a non-empty justification")
        if expires is not None:
            if not isinstance(expires, str):
                raise BaselineError(f"suppression {i} has an invalid expiry date")
            try:
                date.fromisoformat(expires)
            except ValueError:
                raise BaselineError(f"suppression {i} has an invalid expiry date") from None
        entries[fid] = SuppressionInfo(justification=why.strip()[:500], expires=expires)
    return Baseline(entries)


def load_baseline(path: str | Path) -> Baseline:
    try:
        data = read_regular_file(path, MAX_BASELINE_BYTES, follow_final_symlink=True)
    except Exception as exc:  # _ReadRefused or OSError
        raise BaselineError(f"cannot read baseline file ({exc})") from None
    try:
        return parse_baseline(data.decode("utf-8-sig"))
    except UnicodeDecodeError:
        raise BaselineError("baseline is not valid UTF-8") from None
