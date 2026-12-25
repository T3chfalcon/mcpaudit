"""FastAPI application: scans, findings, reports, comparison, rules, stats, settings.

The API orchestrates the same engine, rules, reports and history store as the CLI.
It is a single-operator service (DECISIONS D-07): no user accounts, loopback by
default, a bearer token when exposed beyond loopback.
"""

from __future__ import annotations

import importlib.util
import os
import re
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import HTMLResponse
from starlette.staticfiles import StaticFiles

from mcpaudit import __version__
from mcpaudit.ai import AiError, AiRefusedError, AiUnavailableError, Explainer
from mcpaudit.api.config import ApiConfig
from mcpaudit.api.security import BodyLimitMiddleware, GuardMiddleware
from mcpaudit.core.enums import Category, Severity
from mcpaudit.core.models import Finding, ScanResult
from mcpaudit.core.textsafe import safe_snippet
from mcpaudit.engine import Engine, ScanRequest
from mcpaudit.ingest.adapters.mcp_config import CLIENT_FORMATS
from mcpaudit.ingest.discovery import SourceFile, is_candidate
from mcpaudit.persistence import (
    Comparison,
    ExplanationView,
    FindingIndexPage,
    FindingQuery,
    Overview,
    ScanStore,
    ScanSummary,
    StoreError,
    StoreSettings,
)
from mcpaudit.reporting import EXTENSIONS, RENDERERS
from mcpaudit.reporting.common import gate_failures
from mcpaudit.reporting.html_report import CSP as HTML_REPORT_CSP
from mcpaudit.rules import builtin_registry
from mcpaudit.rules.catalogue import rule_to_dict
from mcpaudit.vulndb.store import OsvStore, is_stale

SCAN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
DEFAULT_UI_DIR = Path(__file__).parent / "webui"
SAFE_NAME = re.compile(r"[^A-Za-z0-9._\-]")
MEDIA = {
    "json": "application/json",
    "markdown": "text/markdown; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "sarif": "application/sarif+json",
}


# --------------------------------------------------------------------------- models
class ScanCreated(BaseModel):
    scan: ScanSummary
    gate: dict[str, Any]
    unsupported_files: list[str]


class DirectoryScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    root: str = Field(min_length=1, max_length=64)
    path: str = Field(default="", max_length=1024)
    project_id: str | None = Field(default=None, max_length=200)
    categories: list[str] = Field(default_factory=list, max_length=7)
    client_format: str | None = None
    fail_on: Severity | None = Severity.HIGH


class SettingsView(BaseModel):
    settings: StoreSettings
    scan_roots: list[str]
    vulndb: dict[str, Any]
    limits: dict[str, int]
    ai: dict[str, Any]
    version: str


class ExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    finding_id: str | None = Field(default=None, max_length=32)


# --------------------------------------------------------------------------- helpers
class _VulnDb:
    """Reloads the OSV store when its metadata changes (e.g. after `mcpaudit db import`)."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self._stamp: float | None = -1.0
        self._store = OsvStore(directory)
        self._lock = threading.Lock()

    def get(self) -> OsvStore:
        meta = self.directory / "meta.json"
        try:
            stamp: float | None = meta.stat().st_mtime
        except OSError:
            stamp = None
        with self._lock:
            if stamp != self._stamp:
                self._store = OsvStore(self.directory)
                self._stamp = stamp
            return self._store


def _clean_name(raw: str | None, index: int, taken: set[str]) -> str:
    base = re.split(r"[\\/]", raw or "")[-1]
    name = SAFE_NAME.sub("_", base)[:100].strip()
    if name in ("", ".", "..") or set(name) == {"."}:
        name = f"upload-{index}.json"
    stem, dot, ext = name.rpartition(".")
    candidate, n = name, 2
    while candidate in taken:
        candidate = f"{stem}-{n}.{ext}" if dot else f"{name}-{n}"
        n += 1
    taken.add(candidate)
    return candidate


def _categories(values: list[str]) -> list[str] | None:
    include: list[str] = []
    valid = {c.value for c in Category}
    for value in values:
        code = value.strip().upper().removeprefix("MCP-")
        if code not in valid:
            raise HTTPException(422, f"unknown category {safe_snippet(value, 20)!r}")
        include.append(f"MCP-{code}")
    return include or None


def _client_format(value: str | None) -> str | None:
    if value in (None, "", "auto"):
        return None
    if value not in CLIENT_FORMATS:
        raise HTTPException(422, "unknown client_format")
    return value


def _gate(result: ScanResult, fail_on: Severity | None) -> dict[str, Any]:
    failures = gate_failures(result, fail_on)
    return {
        "fail_on": fail_on.value if fail_on else None,
        "passed": not failures,
        "failing_results": len(failures),
    }


def _scan_id_or_404(scan_id: str) -> str:
    if not SCAN_ID.match(scan_id):
        raise HTTPException(404, "scan not found")
    return scan_id


# --------------------------------------------------------------------------- factory
def create_app(  # noqa: PLR0915 - route definitions share one closure
    config: ApiConfig,
    store: ScanStore | None = None,
    clock_engine: Callable[[OsvStore], Engine] | None = None,
    explainer_factory: Callable[[StoreSettings], Explainer] | None = None,
) -> FastAPI:
    store = store or ScanStore(config.db_path)
    ai_slots = threading.BoundedSemaphore(2)
    make_explainer = explainer_factory or (
        lambda st: Explainer(model=st.ai_model, effort=st.ai_effort)
    )
    vulndb = _VulnDb(config.osv_dir)
    slots = threading.BoundedSemaphore(config.max_concurrent_scans)
    make_engine = clock_engine or (lambda db: Engine(vulndb=db))

    app = FastAPI(
        title="MCPAudit API",
        version=__version__,
        docs_url=None,  # Swagger/ReDoc load scripts from a CDN; the CSP forbids that
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )
    # Middleware order: last added runs first.
    app.add_middleware(GuardMiddleware, token=config.token, allowed_hosts=config.allowed_hosts)
    app.add_middleware(BodyLimitMiddleware, limit=config.max_body_bytes)
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[h.strip("[]") for h in config.allowed_hosts]
        + [h for h in config.allowed_hosts if h.startswith("[")],
    )
    app.state.store = store
    app.state.scan_slots = slots

    @app.exception_handler(RequestValidationError)
    async def _validation(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI echoes submitted values in "input"; drop them (they may be secrets).
        details = [
            {"loc": list(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "")}
            for e in exc.errors()
        ]
        return JSONResponse({"detail": details}, status_code=422)

    async def _run_scan(
        request: ScanRequest,
        sources: list[SourceFile] | None,
        label: str,
        source_kind: str,
        fail_on: Severity | None,
    ) -> ScanCreated:
        if not slots.acquire(blocking=False):
            raise HTTPException(429, "too many scans in progress; try again shortly")
        try:
            previous = await run_in_threadpool(
                store.latest_tool_hashes, request.project_id or label
            )
            req = ScanRequest(
                target=request.target,
                include_rules=request.include_rules,
                client_format=request.client_format,
                project_id=request.project_id or label,
                previous_tools=previous[1] if previous else None,
                previous_scan_id=previous[0] if previous else None,
            )
            engine = make_engine(vulndb.get())
            if sources is not None:
                result = await run_in_threadpool(engine.scan_sources, req, sources, label)
            else:
                result = await run_in_threadpool(engine.scan, req)
            await run_in_threadpool(store.save, result, source_kind)
            await run_in_threadpool(store.purge)
        finally:
            slots.release()
        row = await run_in_threadpool(store.summary, result.scan_id)
        if row is None:  # pragma: no cover - saved just above
            raise HTTPException(500, "scan was not recorded")
        unsupported = [
            d.file or "" for d in result.diagnostics if d.code == "skip.unsupported_format"
        ]
        return ScanCreated(scan=row, gate=_gate(result, fail_on), unsupported_files=unsupported)

    # ------------------------------------------------------------------ meta
    @app.get("/api/v1/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/version")
    async def version() -> dict[str, Any]:
        rules = list(builtin_registry())
        return {"mcpaudit": __version__, "rules": len(rules)}

    # ------------------------------------------------------------------ scans
    @app.post("/api/v1/scans", status_code=201, response_model=ScanCreated)
    async def create_scan(request: Request) -> ScanCreated:
        try:
            form = await request.form(
                max_files=config.max_upload_files,
                max_fields=20,
                max_part_size=config.max_file_bytes,
            )
        except Exception:
            raise HTTPException(
                400,
                f"invalid upload (max {config.max_upload_files} files, "
                f"{config.max_file_bytes} bytes each)",
            ) from None
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            raise HTTPException(400, "upload at least one file in the 'files' field")
        if len(uploads) > config.max_upload_files:
            raise HTTPException(413, "too many files")
        taken: set[str] = set()
        sources: list[SourceFile] = []
        rejected: list[str] = []
        for i, upload in enumerate(uploads, 1):
            name = _clean_name(upload.filename, i, taken)
            data = await upload.read(config.max_file_bytes + 1)
            await upload.close()
            if len(data) > config.max_file_bytes:
                raise HTTPException(413, f"{name} exceeds {config.max_file_bytes} bytes")
            if not is_candidate(name):
                rejected.append(name)
                continue
            sources.append(SourceFile(rel_path=name, data=data, origin="upload"))
        if rejected and not sources:
            raise HTTPException(
                415,
                "no supported files (.json, .jsonc, .toml, requirements*.txt): "
                + ", ".join(rejected[:20]),
            )
        fields = {k: v for k, v in form.multi_items() if isinstance(v, str)}
        cats = [v for k, v in form.multi_items() if k == "categories" and isinstance(v, str)]
        project = fields.get("project_id") or "upload"
        fail_raw = fields.get("fail_on", "high")
        try:
            fail_on = None if fail_raw == "none" else Severity(fail_raw)
        except ValueError:
            raise HTTPException(422, "fail_on must be a severity or 'none'") from None
        req = ScanRequest(
            target=project,
            include_rules=_categories(cats),
            client_format=_client_format(fields.get("client_format")),
            project_id=safe_snippet(project, 200),
        )
        created = await _run_scan(req, sources, safe_snippet(project, 200), "api-upload", fail_on)
        return created.model_copy(
            update={"unsupported_files": created.unsupported_files + rejected}
        )

    @app.post("/api/v1/scans/directory", status_code=201, response_model=ScanCreated)
    async def scan_directory(body: DirectoryScanRequest) -> ScanCreated:
        if not config.scan_roots:
            raise HTTPException(
                403, "server-side directory scans are disabled (set MCPAUDIT_SCAN_ROOTS)"
            )
        base = config.scan_roots.get(body.root)
        if base is None:
            raise HTTPException(404, "unknown scan root")
        rel = PurePosixPath(body.path.replace("\\", "/"))
        if rel.is_absolute() or ".." in rel.parts:
            raise HTTPException(400, "path must be relative to the scan root")
        target = (base / rel).resolve()
        if not target.is_relative_to(base) or not target.exists():
            raise HTTPException(404, "path not found inside the scan root")
        label = body.project_id or (target.name or body.root)
        req = ScanRequest(
            target=target,
            include_rules=_categories(body.categories),
            client_format=_client_format(body.client_format),
            project_id=safe_snippet(label, 200),
        )
        return await _run_scan(req, None, safe_snippet(label, 200), "api-directory", body.fail_on)

    @app.get("/api/v1/scans")
    async def list_scans(
        project_id: Annotated[str | None, Query(max_length=200)] = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict[str, Any]:
        rows, total = await run_in_threadpool(store.list_scans, project_id, limit, offset)
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "scans": [r.model_dump() for r in rows],
        }

    @app.get("/api/v1/findings", response_model=FindingIndexPage)
    async def find_findings(
        scope: Annotated[str, Query(pattern="^(latest|all)$")] = "latest",
        severity: Annotated[list[Severity] | None, Query()] = None,
        kind: Annotated[list[str] | None, Query()] = None,
        confidence: Annotated[list[str] | None, Query()] = None,
        category: Annotated[list[str] | None, Query()] = None,
        rule_id: Annotated[str | None, Query(max_length=16, pattern="^[A-Za-z0-9-]+$")] = None,
        project_id: Annotated[str | None, Query(max_length=200)] = None,
        scan_id: Annotated[str | None, Query(max_length=64)] = None,
        include_suppressed: bool = False,
        sort: Annotated[str, Query(pattern="^(severity|newest|rule)$")] = "severity",
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> FindingIndexPage:
        """Findings across stored assessments (latest scan per project by default)."""
        kinds = kind or []
        confidences = confidence or []
        categories = category or []
        if len(kinds) > 3 or len(confidences) > 3 or len(categories) > 10:
            raise HTTPException(422, "too many filter values")
        if any(k not in ("finding", "indicator", "observation") for k in kinds):
            raise HTTPException(422, "kind must be finding, indicator or observation")
        if any(c not in ("high", "medium", "low") for c in confidences):
            raise HTTPException(422, "confidence must be high, medium or low")
        if any(not re.fullmatch(r"[A-Za-z]{2,6}", c) for c in categories):
            raise HTTPException(422, "category must be a rule category code such as CFG")
        query = FindingQuery(
            scope=scope,
            severity=[s.value for s in severity or []],
            kind=kinds,
            confidence=confidences,
            category=categories,
            rule_id=rule_id,
            project_id=project_id,
            scan_id=_scan_id_or_404(scan_id) if scan_id is not None else None,
            include_suppressed=include_suppressed,
            sort=sort,
            limit=limit,
            offset=offset,
        )
        return await run_in_threadpool(store.find, query)

    async def _load(scan_id: str) -> ScanResult:
        try:
            result = await run_in_threadpool(store.get, _scan_id_or_404(scan_id))
        except StoreError:
            raise HTTPException(500, "stored scan could not be read") from None
        if result is None:
            raise HTTPException(404, "scan not found")
        return result

    @app.get("/api/v1/scans/{scan_id}")
    async def get_scan(scan_id: str) -> Response:
        result = await _load(scan_id)
        return Response(RENDERERS["json"](result), media_type="application/json")

    @app.delete("/api/v1/scans/{scan_id}", status_code=204)
    async def delete_scan(scan_id: str) -> Response:
        if not await run_in_threadpool(store.delete, _scan_id_or_404(scan_id)):
            raise HTTPException(404, "scan not found")
        return Response(status_code=204)

    @app.get("/api/v1/scans/{scan_id}/findings")
    async def list_findings(
        scan_id: str,
        severity: Annotated[list[Severity] | None, Query()] = None,
        kind: Annotated[str | None, Query(pattern="^(finding|indicator|observation)$")] = None,
        rule_id: Annotated[str | None, Query(max_length=16)] = None,
        include_suppressed: bool = True,
    ) -> dict[str, Any]:
        result = await _load(scan_id)
        selected: list[Finding] = [
            f
            for f in result.findings
            if (not severity or f.severity in severity)
            and (kind is None or f.kind.value == kind)
            and (rule_id is None or f.rule_id == rule_id.upper())
            and (include_suppressed or f.suppressed is None)
        ]
        return {
            "scan_id": result.scan_id,
            "total": len(selected),
            "findings": [f.model_dump(mode="json") for f in selected],
        }

    @app.get("/api/v1/scans/{scan_id}/findings/{finding_id}")
    async def get_finding(scan_id: str, finding_id: str) -> dict[str, Any]:
        result = await _load(scan_id)
        for f in result.findings:
            if f.id == finding_id:
                meta = builtin_registry().get(f.rule_id)
                return {
                    "finding": f.model_dump(mode="json"),
                    "rule": rule_to_dict(meta.meta) if meta else None,
                }
        raise HTTPException(404, "finding not found")

    @app.get("/api/v1/scans/{scan_id}/report")
    async def download_report(
        scan_id: str,
        format: Annotated[str, Query(pattern="^(json|markdown|html|sarif)$")] = "html",
    ) -> Response:
        result = await _load(scan_id)
        body = RENDERERS[format](result)
        headers = {
            "Content-Disposition": f'attachment; filename="mcpaudit-{result.scan_id}{EXTENSIONS[format]}"'
        }
        if format == "html":
            headers["Content-Security-Policy"] = HTML_REPORT_CSP
        return Response(body, media_type=MEDIA[format], headers=headers)

    @app.get("/api/v1/compare", response_model=Comparison)
    async def compare(
        base: Annotated[str, Query(max_length=64)], head: Annotated[str, Query(max_length=64)]
    ) -> Comparison:
        try:
            return await run_in_threadpool(
                store.compare, _scan_id_or_404(base), _scan_id_or_404(head)
            )
        except StoreError:
            raise HTTPException(404, "scan not found") from None

    # ------------------------------------------------------------------ rules, stats, settings
    @app.get("/api/v1/rules")
    async def rules(category: Annotated[list[str] | None, Query()] = None) -> list[dict[str, Any]]:
        include = _categories(category or [])
        return [rule_to_dict(r.meta) for r in builtin_registry().select(include)]

    @app.get("/api/v1/rules/{rule_id}")
    async def rule(rule_id: str) -> dict[str, Any]:
        found = builtin_registry().get(rule_id.upper()[:16])
        if found is None:
            raise HTTPException(404, "rule not found")
        return rule_to_dict(found.meta)

    @app.get("/api/v1/stats/overview", response_model=Overview)
    async def overview() -> Overview:
        return await run_in_threadpool(store.overview)

    def _settings_view() -> SettingsView:
        db = vulndb.get()
        snap = db.snapshot_at()
        return SettingsView(
            settings=store.get_settings(),
            scan_roots=sorted(config.scan_roots),
            vulndb={
                "available": db.is_available(),
                "source": db.source(),
                "snapshot_at": snap.isoformat() if snap else None,
                "stale": is_stale(snap, datetime.now(UTC)) if db.is_available() else True,
            },
            limits={
                "max_upload_files": config.max_upload_files,
                "max_file_bytes": config.max_file_bytes,
                "max_concurrent_scans": config.max_concurrent_scans,
            },
            ai={
                "sdk_installed": importlib.util.find_spec("anthropic") is not None,
                # Presence only: the value is never read into a response or a log.
                "api_key_env_set": bool(os.environ.get("ANTHROPIC_API_KEY")),
                "note": "Credentials are resolved by the Anthropic SDK in the server's environment.",
            },
            version=__version__,
        )

    @app.get("/api/v1/settings", response_model=SettingsView)
    async def get_settings() -> SettingsView:
        return await run_in_threadpool(_settings_view)

    @app.put("/api/v1/settings", response_model=SettingsView)
    async def put_settings(changes: dict[str, Any]) -> SettingsView:
        try:
            await run_in_threadpool(store.update_settings, changes)
        except ValidationError as exc:
            details = [
                {"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()
            ]
            raise HTTPException(422, details) from None
        return await run_in_threadpool(_settings_view)

    # ------------------------------------------------------------------ AI explanations (opt-in)
    @app.post("/api/v1/scans/{scan_id}/explain", response_model=ExplanationView, status_code=201)
    async def explain(scan_id: str, body: ExplainRequest) -> ExplanationView:
        settings = await run_in_threadpool(store.get_settings)
        if not settings.ai_enabled:
            raise HTTPException(403, "AI explanations are disabled (enable them in Settings)")
        result = await _load(scan_id)
        registry = builtin_registry()
        if not ai_slots.acquire(blocking=False):
            raise HTTPException(429, "an explanation is already being generated; try again shortly")
        try:
            explainer = make_explainer(settings)
            if body.finding_id is not None:
                found = next((f for f in result.findings if f.id == body.finding_id), None)
                if found is None:
                    raise HTTPException(404, "finding not found")
                rule_cls = registry.get(found.rule_id)
                explanation = await run_in_threadpool(
                    explainer.explain_finding,
                    result,
                    body.finding_id,
                    rule_cls.meta if rule_cls else None,
                    settings.ai_include_evidence,
                )
            else:
                metas = {r.meta.id: r.meta for r in registry}
                explanation = await run_in_threadpool(
                    explainer.summarize, result, metas, settings.ai_include_evidence
                )
        except AiUnavailableError as exc:
            raise HTTPException(503, str(exc)) from None
        except AiRefusedError as exc:
            raise HTTPException(422, str(exc)) from None
        except AiError as exc:
            raise HTTPException(502, str(exc)) from None
        finally:
            ai_slots.release()
        view = ExplanationView(
            kind=explanation.kind,
            finding_id=explanation.finding_id,
            requested_model=explanation.requested_model,
            model=explanation.model,
            include_evidence=explanation.include_evidence,
            served_by_fallback=explanation.served_by_fallback,
            created_at=explanation.created_at.isoformat(),
            text=explanation.text,
        )
        await run_in_threadpool(store.add_explanation, result.scan_id, view)
        return view

    @app.get("/api/v1/scans/{scan_id}/explanations", response_model=list[ExplanationView])
    async def list_explanations(
        scan_id: str, finding_id: Annotated[str | None, Query(max_length=32)] = None
    ) -> list[ExplanationView]:
        await _load(scan_id)
        return await run_in_threadpool(store.explanations, scan_id, finding_id)

    @app.post("/api/v1/maintenance/purge")
    async def purge() -> dict[str, int]:
        return {"removed": await run_in_threadpool(store.purge)}

    @app.api_route(
        "/api/{rest:path}", methods=["GET", "POST", "PUT", "DELETE"], include_in_schema=False
    )
    async def api_not_found(rest: str) -> None:
        raise HTTPException(404, "not found")

    # Dashboard (same origin as the API, so no CORS is ever needed).
    ui_dir = config.ui_dir or DEFAULT_UI_DIR
    if (ui_dir / "index.html").is_file():
        # StaticFiles refuses paths outside the directory and does not follow symlinks.
        app.mount("/", StaticFiles(directory=ui_dir, html=True), name="dashboard")
    else:

        @app.get("/", include_in_schema=False)
        async def no_dashboard() -> HTMLResponse:
            return HTMLResponse(
                "<!doctype html><title>MCPAudit</title><p>The dashboard has not been built. "
                "Run <code>npm ci &amp;&amp; npm run build</code> in <code>frontend/</code>. "
                "The API is available under <code>/api/v1</code>.</p>"
            )

    return app
