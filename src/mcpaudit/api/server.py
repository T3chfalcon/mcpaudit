"""Run the API with uvicorn (used by `mcpaudit serve`)."""

from __future__ import annotations

import copy
from typing import Any

from mcpaudit.api.app import create_app
from mcpaudit.api.config import ApiConfig


def log_config() -> dict[str, Any]:
    """uvicorn's default logging config with the redacting filter on every handler."""
    from uvicorn.config import LOGGING_CONFIG  # noqa: PLC0415

    cfg = copy.deepcopy(LOGGING_CONFIG)
    cfg.setdefault("filters", {})["redact"] = {"()": "mcpaudit.core.redaction.RedactingFilter"}
    for handler in cfg.get("handlers", {}).values():
        handler.setdefault("filters", []).append("redact")
    return cfg


def serve(config: ApiConfig, host: str, port: int, log_level: str = "info") -> None:
    import uvicorn  # noqa: PLC0415 - optional dependency, imported only when serving

    config.check_bind(host)
    uvicorn.run(
        create_app(config),
        host=host,
        port=port,
        log_level=log_level,
        log_config=log_config(),
        server_header=False,
        date_header=False,
        proxy_headers=False,  # never trust X-Forwarded-* from clients
    )
