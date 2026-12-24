"""Version comparison and OSV range evaluation (npm SemVer, PyPI PEP 440).

Deterministic and offline. Unparseable versions raise VersionError and are
treated by callers as "cannot determine", never as "not affected".
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from functools import total_ordering
from typing import Any

from packaging.version import InvalidVersion, Version

_SEMVER = re.compile(
    r"^v?(0|[1-9]\d{0,9})\.(0|[1-9]\d{0,9})\.(0|[1-9]\d{0,9})"
    r"(?:-([0-9A-Za-z\-]{1,64}(?:\.[0-9A-Za-z\-]{1,64}){0,15}))?(?:\+[0-9A-Za-z.\-]{1,128})?$"
)


class VersionError(ValueError):
    pass


@total_ordering
class SemVer:
    __slots__ = ("core", "pre")

    def __init__(self, text: str) -> None:
        m = _SEMVER.match(text.strip())
        if not m:
            raise VersionError("not a SemVer version")
        self.core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        self.pre: tuple[tuple[int, int | str], ...] = tuple(
            (0, int(p)) if p.isdigit() else (1, p) for p in (m.group(4) or "").split(".") if p
        )

    def _key(self) -> tuple[Any, ...]:
        # A release sorts after all of its pre-releases.
        return (self.core, 1 if not self.pre else 0, self.pre)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SemVer) and self._key() == other._key()

    def __lt__(self, other: SemVer) -> bool:
        return self._key() < other._key()

    def __hash__(self) -> int:
        return hash(self._key())


def parse(ecosystem: str, text: str) -> Any:
    eco = ecosystem.lower()
    if eco == "npm":
        return SemVer(text)
    if eco == "pypi":
        try:
            return Version(text)
        except InvalidVersion:
            raise VersionError("not a PEP 440 version") from None
    raise VersionError(f"unsupported ecosystem {ecosystem}")


def _event_version(ecosystem: str, value: str) -> Any:
    if value == "0":
        return None  # "introduced: 0" = from the beginning
    return parse(ecosystem, value)


def is_affected(ecosystem: str, version: str, affected: Mapping[str, Any]) -> bool:
    """Evaluate one OSV `affected` entry for an exact version."""
    versions = affected.get("versions")
    if isinstance(versions, list) and version in versions:
        return True
    target = parse(ecosystem, version)
    ranges = affected.get("ranges")
    if not isinstance(ranges, list):
        return False
    for rng in ranges:
        if not isinstance(rng, dict) or rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = _sorted_events(ecosystem, rng.get("events"))
        state = False
        for kind, ver in events:
            if ver is not None and ver > target:
                break
            if kind == "introduced":
                state = True
            elif kind == "fixed" or (kind == "last_affected" and ver is not None and ver < target):
                state = False
        if state:
            return True
    return False


def _sorted_events(ecosystem: str, events: Any) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if not isinstance(events, Sequence):
        return out
    for ev in events:
        if not isinstance(ev, dict) or len(ev) != 1:
            continue
        kind, value = next(iter(ev.items()))
        if kind not in ("introduced", "fixed", "last_affected") or not isinstance(value, str):
            continue
        try:
            out.append((kind, _event_version(ecosystem, value)))
        except VersionError:
            continue
    # None (= "0") sorts first; stable for equal versions keeps OSV order.
    return sorted(out, key=lambda e: (e[1] is not None, e[1] if e[1] is not None else 0))
