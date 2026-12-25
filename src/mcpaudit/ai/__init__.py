"""Optional AI explanations (Claude API). MCPAudit works fully without this package's
optional dependency or any credential; nothing here can create or change findings."""

from mcpaudit.ai.explain import (
    DEFAULT_MODEL,
    AiError,
    AiExplanation,
    AiRefusedError,
    AiUnavailableError,
    Explainer,
)

__all__ = [
    "DEFAULT_MODEL",
    "AiError",
    "AiExplanation",
    "AiRefusedError",
    "AiUnavailableError",
    "Explainer",
]
