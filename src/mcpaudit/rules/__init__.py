"""Built-in detection rules. Importing this package registers them in
DEFAULT_REGISTRY."""

from mcpaudit.core.registry import DEFAULT_REGISTRY, RuleRegistry
from mcpaudit.rules import auth, cfg, dep, inj, sec, tool, trn  # noqa: F401

RULESET_MODULES = ("cfg", "sec", "tool", "inj", "dep", "trn", "auth")


def builtin_registry() -> RuleRegistry:
    return DEFAULT_REGISTRY
