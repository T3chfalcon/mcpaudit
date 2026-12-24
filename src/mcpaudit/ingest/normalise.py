"""Document -> artifacts dispatcher (pipeline steps 4-5, ARCHITECTURE.md section 3).

A document can yield several artifacts: e.g. ~/.claude.json holds both
user-level and per-project server maps; a server.json holds remotes and
packages. Every adapter failure is contained to a diagnostic.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from mcpaudit.core.artifacts import Artifact, Document
from mcpaudit.core.models import Diagnostic
from mcpaudit.ingest.adapters import dependencies, mcp_config, metadata, tool_catalog

_Step = Callable[[], tuple[Sequence[Artifact], Sequence[Diagnostic]]]


def normalise(
    doc: Document, client_format: str | None = None
) -> tuple[list[Artifact], list[Diagnostic]]:
    artifacts: list[Artifact] = [doc]
    diags: list[Diagnostic] = []
    steps: tuple[tuple[str, _Step], ...] = (
        ("mcp_config", lambda: mcp_config.adapt(doc, client_format)),
        ("server_json", lambda: (metadata.adapt_server_json(doc), [])),
        ("tool_catalog", lambda: (tool_catalog.adapt(doc), [])),
        ("dependencies", lambda: dependencies.adapt(doc)),
        ("oauth", lambda: (metadata.adapt_oauth(doc), [])),
    )
    for name, step in steps:
        try:
            found, step_diags = step()
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            # Unexpected shapes in untrusted input must not abort the scan.
            diags.append(
                Diagnostic(
                    code="normalise.adapter_error",
                    file=doc.path,
                    message=f"{name} adapter failed ({type(exc).__name__})",
                )
            )
            continue
        diags.extend(step_diags)
        for artifact in found:
            artifacts.append(artifact)
            servers = getattr(artifact, "servers", None)
            if servers:
                artifacts.extend(servers)
    return artifacts, diags
