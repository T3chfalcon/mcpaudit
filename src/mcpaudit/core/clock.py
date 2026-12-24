"""Injectable clock so reports can be reproduced (FR-REP-03)."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Protocol


class Clock(Protocol):
    def now(self) -> datetime: ...


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC).replace(microsecond=0)


class FixedClock:
    def __init__(self, instant: datetime) -> None:
        if instant.tzinfo is None:
            raise ValueError("FixedClock requires a timezone-aware datetime")
        self._instant = instant.astimezone(UTC)

    def now(self) -> datetime:
        return self._instant


def clock_from_env(environ: dict[str, str] | None = None) -> Clock:
    """Honour SOURCE_DATE_EPOCH (reproducible-builds.org convention)."""
    env = os.environ if environ is None else environ
    raw = env.get("SOURCE_DATE_EPOCH")
    if raw is None or raw == "":
        return SystemClock()
    if not raw.isdigit() or len(raw) > 12:
        raise ValueError("SOURCE_DATE_EPOCH must be a non-negative integer of seconds")
    return FixedClock(datetime.fromtimestamp(int(raw), tz=UTC))
