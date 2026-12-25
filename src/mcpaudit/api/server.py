"""Run the API with uvicorn (used by `mcpaudit serve`)."""

from __future__ import annotations

from mcpaudit.api.app import create_app
from mcpaudit.api.config import ApiConfig


def serve(config: ApiConfig, host: str, port: int, log_level: str = "info") -> None:
    import uvicorn  # noqa: PLC0415 - optional dependency, imported only when serving

    config.check_bind(host)
    uvicorn.run(
        create_app(config),
        host=host,
        port=port,
        log_level=log_level,
        server_header=False,
        date_header=False,
        proxy_headers=False,  # never trust X-Forwarded-* from clients
    )
