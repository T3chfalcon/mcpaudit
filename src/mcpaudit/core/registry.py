"""Rule registry with metadata validation.

Registration fails loudly on duplicate IDs or incomplete metadata, so a rule
without limitations or remediation text cannot ship (FR-DET-02).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from mcpaudit.core.enums import Kind, Severity
from mcpaudit.core.rule import Rule

RULE_ID_PATTERN = re.compile(r"^MCP-(CFG|SEC|TOOL|INJ|DEP|TRN|AUTH)-\d{3}$")
_REQUIRED_TEXT = ("title", "description", "detection_logic", "limitations", "impact", "remediation")


class RuleRegistrationError(ValueError):
    pass


def validate_rule(rule_cls: type[Rule]) -> None:
    meta = getattr(rule_cls, "meta", None)
    if meta is None:
        raise RuleRegistrationError(f"{rule_cls.__name__} has no meta")
    if not RULE_ID_PATTERN.match(meta.id):
        raise RuleRegistrationError(f"invalid rule id {meta.id!r}")
    if meta.id.split("-")[1] != meta.category.value:
        raise RuleRegistrationError(f"{meta.id}: id prefix does not match category")
    for name in _REQUIRED_TEXT:
        if not getattr(meta, name).strip():
            raise RuleRegistrationError(f"{meta.id}: '{name}' must not be empty")
    if not meta.applies_to:
        raise RuleRegistrationError(f"{meta.id}: applies_to must not be empty")
    mod_ids = [m.id for m in meta.severity_modifiers]
    if len(mod_ids) != len(set(mod_ids)):
        raise RuleRegistrationError(f"{meta.id}: duplicate severity modifier ids")
    if meta.kind is Kind.INDICATOR and meta.default_severity is Severity.CRITICAL:
        raise RuleRegistrationError(f"{meta.id}: indicators cannot default to critical (D-10)")


class RuleRegistry:
    def __init__(self, rules: Iterable[type[Rule]] = ()) -> None:
        self._rules: dict[str, type[Rule]] = {}
        for rule in rules:
            self.register(rule)

    def register(self, rule_cls: type[Rule]) -> type[Rule]:
        validate_rule(rule_cls)
        rule_id = rule_cls.meta.id
        if rule_id in self._rules:
            raise RuleRegistrationError(f"duplicate rule id {rule_id}")
        self._rules[rule_id] = rule_cls
        return rule_cls

    def __iter__(self) -> Iterator[type[Rule]]:
        return iter(sorted(self._rules.values(), key=lambda r: r.meta.id))

    def __len__(self) -> int:
        return len(self._rules)

    def get(self, rule_id: str) -> type[Rule] | None:
        return self._rules.get(rule_id)

    def ids(self) -> list[str]:
        return sorted(self._rules)

    def select(
        self, include: Iterable[str] | None = None, exclude: Iterable[str] = ()
    ) -> list[type[Rule]]:
        """Select rules by exact id or category prefix (e.g. 'MCP-SEC')."""
        inc = list(include) if include is not None else None
        exc = list(exclude)

        def matches(rule_id: str, patterns: list[str]) -> bool:
            return any(rule_id == p or rule_id.startswith(p.rstrip("-") + "-") for p in patterns)

        return [
            r
            for r in self
            if (inc is None or matches(r.meta.id, inc)) and not matches(r.meta.id, exc)
        ]


# Global registry populated by built-in rule modules (Phase 3).
DEFAULT_REGISTRY = RuleRegistry()


def register(rule_cls: type[Rule]) -> type[Rule]:
    """Class decorator for built-in rules."""
    return DEFAULT_REGISTRY.register(rule_cls)
