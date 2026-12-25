"""Scan pipeline (ARCHITECTURE.md section 3).

discover -> parse -> normalise -> run rules -> redact -> score -> baseline -> ScanResult

The engine never executes scanned content and, in static mode, never opens a
network connection. Rule failures are contained: a rule that raises produces
an `error` check, and the scan continues.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from itertools import islice
from pathlib import Path

from mcpaudit import __version__
from mcpaudit.baseline import Baseline
from mcpaudit.core.artifacts import (
    Artifact,
    ArtifactSet,
    DependencyManifest,
    OAuthMetadata,
    ServerDefinition,
    ToolCatalog,
)
from mcpaudit.core.clock import Clock, clock_from_env
from mcpaudit.core.enums import CheckStatus, ScanMode
from mcpaudit.core.fingerprint import finding_fingerprint, tool_definition_hash
from mcpaudit.core.limits import Limits
from mcpaudit.core.models import (
    AffectedComponent,
    CheckResult,
    Diagnostic,
    Evidence,
    Finding,
    Inventory,
    InventoryServer,
    ScanResult,
    SourceLocation,
    ToolFingerprint,
    VulnDbStatus,
)
from mcpaudit.core.redaction import Redactor, collect_sensitive_literals, mask_secret
from mcpaudit.core.registry import RuleRegistry
from mcpaudit.core.rule import RawResult, Rule, RuleContext, RuleMeta, SkipCheck, VulnDbReader
from mcpaudit.core.scoring import UnknownModifierError, resolve_severity, summarise
from mcpaudit.core.textsafe import escape_untrusted, safe_snippet, truncate
from mcpaudit.ingest.discovery import DiscoveryResult, SourceFile, discover
from mcpaudit.ingest.loaders import load_document
from mcpaudit.ingest.normalise import normalise
from mcpaudit.rules import builtin_registry
from mcpaudit.vulndb.store import is_stale

STATIC_LIMITATIONS: tuple[str, ...] = (
    "Static analysis examines configuration and metadata only. It does not prove that any "
    "server is exploitable, and a clean result does not prove that a server is safe.",
    "Server implementation flaws (for example injection inside tool handlers, missing token "
    "audience validation or token passthrough) cannot be detected from configuration.",
    "Prompt-injection results are heuristic indicators that require manual validation; "
    "paraphrased or non-English instructions may not be detected.",
    "Tool behaviour at runtime and content returned by tools are not examined.",
    "Environment variable references are not resolved; values supplied at runtime are not seen.",
)
FATAL_DIAGNOSTICS = frozenset({"io.root_missing"})
MAX_FIELD_CHARS = 1000


class UnsupportedModeError(RuntimeError):
    pass


@dataclass(frozen=True)
class ScanRequest:
    target: str | Path
    mode: ScanMode = ScanMode.STATIC
    limits: Limits = field(default_factory=Limits)
    include_rules: Sequence[str] | None = None
    exclude_rules: Sequence[str] = ()
    exclude_globs: Sequence[str] = ()
    baseline: Baseline | None = None
    scan_id: str | None = None
    project_id: str | None = None
    client_format: str | None = None  # None = detect from structure
    previous_tools: Mapping[str, str] | None = None  # from the caller's scan history
    previous_scan_id: str | None = None


Progress = Callable[[str], None]


@dataclass
class _Pending:
    meta: RuleMeta
    raw: RawResult


def ruleset_version(rules: Iterable[type[Rule]]) -> str:
    material = ";".join(
        f"{r.meta.id}:{r.meta.version}" for r in sorted(rules, key=lambda r: r.meta.id)
    )
    return "rules-" + hashlib.sha256(material.encode()).hexdigest()[:12]


class Engine:
    def __init__(
        self,
        registry: RuleRegistry | None = None,
        clock: Clock | None = None,
        vulndb: VulnDbReader | None = None,
        progress: Progress | None = None,
    ) -> None:
        self.registry = registry if registry is not None else builtin_registry()
        self.clock = clock if clock is not None else clock_from_env()
        self.vulndb = vulndb
        self.progress = progress or (lambda _msg: None)

    # -- entry points --------------------------------------------------------
    def scan(self, request: ScanRequest) -> ScanResult:
        if request.mode is not ScanMode.STATIC:
            raise UnsupportedModeError(
                f"scan mode '{request.mode.value}' is not available in this version; "
                "only static mode is implemented"
            )
        started = self.clock.now()
        self.progress("discovering files")
        discovery = discover(request.target, request.limits, exclude_globs=request.exclude_globs)
        return self._run(request, discovery, started)

    def scan_sources(
        self, request: ScanRequest, files: Sequence[SourceFile], root_name: str
    ) -> ScanResult:
        """Scan in-memory files (API uploads, live metadata). Same pipeline."""
        started = self.clock.now()
        discovery = DiscoveryResult(root_name=root_name, files=list(files), examined=len(files))
        return self._run(request, discovery, started)

    # -- pipeline ------------------------------------------------------------
    def _run(
        self, request: ScanRequest, discovery: DiscoveryResult, started: datetime
    ) -> ScanResult:
        limits = request.limits
        diagnostics: list[Diagnostic] = list(discovery.diagnostics)
        artifacts: list[Artifact] = []
        parsed = 0
        unrecognised: list[str] = []
        self.progress(f"parsing {len(discovery.files)} file(s)")
        for source in sorted(discovery.files, key=lambda f: f.rel_path):
            loaded = load_document(source, limits)
            if isinstance(loaded, Diagnostic):
                diagnostics.append(loaded)
                continue
            parsed += 1
            found, diags = normalise(loaded, request.client_format)
            if len(found) == 1:  # only the Document itself: no MCP structure recognised
                unrecognised.append(source.rel_path)
            artifacts.extend(found)
            diagnostics.extend(diags)

        artifact_set = ArtifactSet(tuple(artifacts))
        known_secrets = collect_sensitive_literals(artifact_set)
        ctx = RuleContext(
            limits=limits,
            artifact_set=artifact_set,
            vulndb=self.vulndb,
            known_secrets=frozenset(known_secrets),
            previous_tools=request.previous_tools,
            previous_scan_id=request.previous_scan_id,
        )
        rule_classes = self.registry.select(request.include_rules, request.exclude_rules)
        self.progress(f"running {len(rule_classes)} rule(s)")
        checks: list[CheckResult] = []
        pending: list[_Pending] = []
        candidates: list[Artifact] = [*artifacts, artifact_set]
        for rule_cls in rule_classes:
            rule = rule_cls()
            targets = [a for a in candidates if rule.applies(a)]
            if not targets:
                checks.append(
                    CheckResult(rule_id=rule.meta.id, target="*", status=CheckStatus.NOT_APPLICABLE)
                )
                continue
            for target in targets:
                checks.append(self._run_rule(rule, target, ctx, pending, diagnostics))

        findings = self._build_findings(
            pending, known_secrets, limits, request.baseline, diagnostics
        )
        finished = self.clock.now()
        return ScanResult(
            scan_id=request.scan_id or str(uuid.uuid4()),
            project_id=safe_snippet(request.project_id or discovery.root_name, 200),
            started_at=started,
            finished_at=finished,
            scanner_version=__version__,
            ruleset_version=ruleset_version(rule_classes),
            mode=request.mode,
            rules_executed=[r.meta.id for r in rule_classes],
            checks=sorted(checks, key=lambda c: (c.rule_id, c.target)),
            diagnostics=_sanitise_diagnostics(diagnostics, known_secrets),
            findings=findings,
            summary=summarise(findings),
            inventory=_inventory(artifacts, discovery.examined, parsed, unrecognised),
            vulndb=self._vulndb_status(),
            limitations=list(STATIC_LIMITATIONS),
            compared_with=request.previous_scan_id if request.previous_tools is not None else None,
        )

    def _run_rule(
        self,
        rule: Rule,
        target: Artifact,
        ctx: RuleContext,
        pending: list[_Pending],
        diagnostics: list[Diagnostic],
    ) -> CheckResult:
        meta = rule.meta
        target_id = safe_snippet(target.target, 300)
        cap = ctx.limits.max_results_per_rule_artifact
        try:
            results = list(islice(rule.check(target, ctx), cap + 1))
            for r in results:  # validate modifiers now, so a rule bug is an error check
                resolve_severity(meta, r.modifiers)
        except SkipCheck as skip:
            return CheckResult(
                rule_id=meta.id,
                target=target_id,
                status=CheckStatus.SKIPPED,
                reason=safe_snippet(skip.reason, 300),
            )
        except UnknownModifierError:
            return CheckResult(
                rule_id=meta.id,
                target=target_id,
                status=CheckStatus.ERROR,
                reason="rule used an undeclared severity modifier",
            )
        except Exception as exc:
            return CheckResult(
                rule_id=meta.id,
                target=target_id,
                status=CheckStatus.ERROR,
                reason=f"rule raised {type(exc).__name__}",
            )
        if len(results) > cap:
            results = results[:cap]
            diagnostics.append(
                Diagnostic(
                    code="limit.results_per_rule",
                    file=target.file or None,
                    message=f"{meta.id}: results truncated at {cap}",
                )
            )
        pending.extend(_Pending(meta, r) for r in results)
        status = CheckStatus.FAILED if results else CheckStatus.PASSED
        return CheckResult(rule_id=meta.id, target=target_id, status=status)

    def _build_findings(
        self,
        pending: list[_Pending],
        known_secrets: set[str],
        limits: Limits,
        baseline: Baseline | None,
        diagnostics: list[Diagnostic],
    ) -> list[Finding]:
        secrets = set(known_secrets)
        for p in pending:
            secrets.update(p.raw.evidence.secrets)
            if p.raw.evidence.matched_secret:
                secrets.add(p.raw.evidence.matched_secret)
        redactor = Redactor(secrets)

        def clean(text: str, limit: int = MAX_FIELD_CHARS) -> str:
            return safe_snippet(redactor.redact(text), limit)

        now = self.clock.now()
        seen: set[str] = set()
        findings: list[Finding] = []
        for p in pending:
            meta, raw = p.meta, p.raw
            fid = finding_fingerprint(
                meta.id,
                raw.location.file,
                raw.location.pointer,
                raw.affected_type,
                raw.affected_name,
                raw.discriminator,
            )
            if fid in seen:
                continue
            seen.add(fid)
            severity, rationale = resolve_severity(meta, raw.modifiers)
            ev = raw.evidence
            matched = None
            if ev.matched_secret:
                matched = mask_secret(ev.matched_secret)
            elif ev.matched is not None:
                matched = clean(ev.matched, limits.max_snippet_chars)
            suppressed = None
            if baseline is not None:
                suppressed, expired = baseline.lookup(fid, now.date())
                if expired:
                    diagnostics.append(
                        Diagnostic(
                            code="baseline.expired",
                            file=None,
                            message=f"suppression for {fid} has expired",
                        )
                    )
            findings.append(
                Finding(
                    id=fid,
                    rule_id=meta.id,
                    title=meta.title,
                    description=clean(raw.description) if raw.description else meta.description,
                    kind=meta.kind,
                    severity=severity,
                    severity_rationale=rationale,
                    confidence=raw.confidence or meta.default_confidence,
                    evidence=Evidence(
                        summary=clean(ev.summary),
                        snippet=clean(ev.snippet, limits.max_snippet_chars) if ev.snippet else None,
                        matched=matched,
                        context={clean(k, 100): clean(v, 300) for k, v in sorted(ev.context)},
                    ),
                    location=SourceLocation(
                        file=escape_untrusted(raw.location.file, keep_newlines=False),
                        pointer=truncate(
                            escape_untrusted(raw.location.pointer, keep_newlines=False), 500
                        ),
                        line=raw.location.line,
                        column=raw.location.column,
                    ),
                    affected=AffectedComponent(
                        type=raw.affected_type, name=clean(raw.affected_name, 200)
                    ),
                    impact=meta.impact,
                    remediation=meta.remediation,
                    references=list(meta.references),
                    cwe=list(meta.cwe),
                    detected_at=now,
                    suppressed=suppressed,
                )
            )
        findings.sort(
            key=lambda f: (-f.severity.rank, f.rule_id, f.location.file, f.location.pointer, f.id)
        )
        return findings

    def _vulndb_status(self) -> VulnDbStatus | None:
        if self.vulndb is None:
            return VulnDbStatus(available=False)
        if not self.vulndb.is_available():
            return VulnDbStatus(available=False, source=self.vulndb.source())
        snapshot = self.vulndb.snapshot_at()
        return VulnDbStatus(
            available=True,
            source=self.vulndb.source(),
            snapshot_at=snapshot,
            stale=is_stale(snapshot, self.clock.now()),
        )


def _sanitise_diagnostics(diagnostics: Sequence[Diagnostic], secrets: set[str]) -> list[Diagnostic]:
    """Diagnostics may quote paths or JSON pointers built from scanned keys: escape and
    redact every field so they can neither leak secrets nor inject control sequences."""
    redactor = Redactor(secrets)
    cleaned = {
        (d.code, d.file, d.message): Diagnostic(
            code=d.code,
            file=safe_snippet(redactor.redact(d.file), 500) if d.file is not None else None,
            message=safe_snippet(redactor.redact(d.message), MAX_FIELD_CHARS),
        )
        for d in diagnostics
    }
    return sorted(cleaned.values(), key=lambda d: (d.file or "", d.code, d.message))


def _inventory(
    artifacts: Sequence[Artifact], examined: int, parsed: int, unrecognised: Sequence[str]
) -> Inventory:
    servers = sorted(
        (
            InventoryServer(
                name=safe_snippet(a.name, 200),
                transport=a.transport,
                client_format=a.client_format,
                location=SourceLocation(
                    file=escape_untrusted(a.location.file, keep_newlines=False),
                    pointer=safe_snippet(a.location.pointer, 500),
                    line=a.location.line,
                    column=a.location.column,
                ),
            )
            for a in artifacts
            if isinstance(a, ServerDefinition)
        ),
        key=lambda s: (s.location.file, s.location.pointer),
    )
    catalogs = [a for a in artifacts if isinstance(a, ToolCatalog)]
    return Inventory(
        files_examined=examined,
        files_parsed=parsed,
        servers=servers,
        tool_catalogs=len(catalogs),
        tools=sum(len(c.tools) for c in catalogs),
        dependency_manifests=sum(1 for a in artifacts if isinstance(a, DependencyManifest)),
        oauth_documents=sum(1 for a in artifacts if isinstance(a, OAuthMetadata)),
        unrecognised_files=[escape_untrusted(p, keep_newlines=False) for p in unrecognised[:200]],
        unrecognised_count=len(unrecognised),
        tool_fingerprints=tool_fingerprints(catalogs),
    )


def tool_fingerprints(catalogs: Sequence[ToolCatalog]) -> list[ToolFingerprint]:
    """Definition hashes for every tool, keyed by the same server label rules use."""
    out = {
        (c.server_name or c.path, t.name): tool_definition_hash(
            t.name,
            t.title,
            t.description.value if t.description else None,
            t.input_schema,
            t.annotations,
        )
        for c in catalogs
        for t in c.tools
    }
    return [
        ToolFingerprint(
            server=safe_snippet(server, 200), tool=safe_snippet(tool, 200), sha256=digest
        )
        for (server, tool), digest in sorted(out.items())
    ]


__all__ = ["FATAL_DIAGNOSTICS", "Engine", "ScanRequest", "UnsupportedModeError"]
