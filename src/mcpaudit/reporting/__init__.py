"""Report renderers (JSON, Markdown, HTML). Depend only on mcpaudit.core."""

from __future__ import annotations

from collections.abc import Callable

from mcpaudit.core.models import ScanResult
from mcpaudit.reporting.html_report import render_html
from mcpaudit.reporting.json_report import load_json_report, render_json
from mcpaudit.reporting.markdown_report import render_markdown

RENDERERS: dict[str, Callable[[ScanResult], str]] = {
    "json": render_json,
    "markdown": render_markdown,
    "html": render_html,
}
EXTENSIONS = {"json": ".json", "markdown": ".md", "html": ".html"}

__all__ = [
    "EXTENSIONS",
    "RENDERERS",
    "load_json_report",
    "render_html",
    "render_json",
    "render_markdown",
]
