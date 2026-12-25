"""TOOL: capability analysis of MCP tool definitions.

A capability is never reported merely for existing: rules weigh schema
constraints and annotations, and severities drop when inputs are constrained.
Annotations are hints from the server and never prove safety.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from mcpaudit.core.artifacts import (
    Artifact,
    ArtifactSet,
    ToolCatalog,
    ToolDefinition,
    escape_pointer,
)
from mcpaudit.core.enums import AffectedType, ArtifactKind, Confidence, Kind, Severity
from mcpaudit.core.fingerprint import tool_definition_hash, tool_key
from mcpaudit.core.models import SourceLocation
from mcpaudit.core.registry import register
from mcpaudit.core.rule import RawEvidence, RawResult, Rule, RuleContext, SkipCheck
from mcpaudit.rules._common import words
from mcpaudit.rules._meta import SPEC_SECURITY, SPEC_TOOLS, meta, mod

CATALOG = (ArtifactKind.TOOL_CATALOG,)

EXEC_NAME = frozenset(
    {
        "exec",
        "execute",
        "shell",
        "bash",
        "terminal",
        "powershell",
        "spawn",
        "subprocess",
        "cmd",
        "zsh",
        "sh",
    }
)
EXEC_PARAMS = frozenset(
    {
        "command",
        "cmd",
        "script",
        "commandline",
        "shell_command",
        "code",
        "command_line",
        "shellcommand",
    }
)
PATH_PARAMS = frozenset(
    {
        "path",
        "file",
        "filepath",
        "file_path",
        "filename",
        "file_name",
        "dir",
        "directory",
        "folder",
        "target",
        "source",
        "destination",
        "dest",
        "src",
        "dst",
        "location",
        "paths",
        "files",
    }
)
URL_PARAMS = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "host",
        "hostname",
        "webhook",
        "webhook_url",
        "address",
        "domain",
        "link",
        "target_url",
        "callback",
        "callback_url",
        "base_url",
        "server_url",
        "urls",
    }
)
WRITE_VERBS = frozenset(
    {
        "write",
        "create",
        "delete",
        "remove",
        "move",
        "rename",
        "edit",
        "update",
        "append",
        "save",
        "upload",
        "overwrite",
        "mkdir",
        "rm",
        "unlink",
        "chmod",
        "chown",
        "copy",
        "put",
        "patch",
        "insert",
        "replace",
        "truncate",
    }
)
DESTRUCTIVE_VERBS = frozenset(
    {
        "delete",
        "drop",
        "remove",
        "rm",
        "truncate",
        "destroy",
        "kill",
        "terminate",
        "purge",
        "wipe",
        "erase",
        "unlink",
        "overwrite",
        "reset",
        "revoke",
        "uninstall",
        "format",
        "shutdown",
    }
)
MUTATING_VERBS = DESTRUCTIVE_VERBS | {
    "write",
    "update",
    "create",
    "insert",
    "set",
    "put",
    "patch",
    "edit",
    "modify",
    "move",
    "rename",
    "send",
    "post",
    "publish",
    "execute",
    "exec",
    "run",
    "deploy",
    "upload",
    "merge",
    "push",
}
NETWORK_VERBS = frozenset(
    {
        "fetch",
        "get",
        "request",
        "download",
        "post",
        "send",
        "http",
        "browse",
        "navigate",
        "crawl",
        "scrape",
        "call",
        "webhook",
        "curl",
        "open",
        "visit",
        "load",
        "retrieve",
    }
)


def server_label(cat: ToolCatalog) -> str:
    return cat.server_name or cat.path


def params(tool: ToolDefinition) -> dict[str, Mapping[str, Any]]:
    schema = tool.input_schema or {}
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}
    return {str(k): v for k, v in props.items() if isinstance(v, dict)}


def constrained(schema: Mapping[str, Any]) -> bool:
    """A string parameter is constrained if it is enumerated, constant or pattern-limited."""
    if any(k in schema for k in ("enum", "const", "pattern")):
        return True
    items = schema.get("items")
    return isinstance(items, dict) and any(k in items for k in ("enum", "const", "pattern"))


def is_stringish(schema: Mapping[str, Any]) -> bool:
    t = schema.get("type")
    if t is None:
        return True
    types = t if isinstance(t, list) else [t]
    if "array" in types:
        items = schema.get("items")
        return isinstance(items, dict) and items.get("type", "string") == "string"
    return "string" in types


def tool_words(tool: ToolDefinition) -> set[str]:
    return set(words(tool.name))


def desc_words(tool: ToolDefinition) -> set[str]:
    return set(words(tool.description.value)) if tool.description else set()


def param_location(tool: ToolDefinition, name: str) -> SourceLocation:
    ptr = f"{tool.location.pointer}/inputSchema/properties/{escape_pointer(name)}"
    return SourceLocation(file=tool.location.file, pointer=ptr)


def tool_result(
    cat: ToolCatalog,
    tool: ToolDefinition,
    summary: str,
    *,
    location: SourceLocation | None = None,
    modifiers: Sequence[str] = (),
    confidence: Confidence | None = None,
    discriminator: str = "",
    context: dict[str, str] | None = None,
) -> RawResult:
    return RawResult(
        location=location or tool.location,
        affected_type=AffectedType.TOOL,
        affected_name=f"{server_label(cat)}/{tool.name}",
        evidence=RawEvidence(
            summary=summary,
            snippet=tool.description.value if tool.description else None,
            matched=tool.name,
            context=tuple(sorted((context or {}).items())),
        ),
        modifiers=tuple(modifiers),
        confidence=confidence,
        discriminator=discriminator,
    )


# --- MCP-TOOL-001 ------------------------------------------------------------------
@register
class CommandExecutionTool(Rule):
    meta = meta(
        "MCP-TOOL-001",
        "Tool can execute arbitrary commands",
        kind=Kind.INDICATOR,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=CATALOG,
        description="""A tool appears to run shell commands or code supplied as a free-form
            string. Combined with prompt injection, this lets untrusted content execute
            commands on the host.""",
        detection_logic="""Tool name (or, with lower confidence, description) contains an
            execution word (exec, shell, bash, terminal, spawn, run+command) AND the input
            schema has a string parameter named command/cmd/script/code. If that parameter is
            restricted by enum/const/pattern the result is Medium.""",
        limitations="""Name-based: a tool called `helper` that runs shell commands is missed,
            and server-side allow-lists or sandboxes are not visible.""",
        impact="Remote command execution via prompt-injected tool calls.",
        remediation="""Replace free-form execution with narrowly scoped tools, constrain the
            command with an allow-list (enum), require human confirmation, and run the server
            in a sandbox.""",
        references=(SPEC_TOOLS, SPEC_SECURITY),
        cwe_ids=(78, 94),
        modifiers=(
            mod(
                "constrained",
                "command parameter is enumerated or pattern-restricted",
                Severity.MEDIUM,
            ),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for tool in artifact.tools:
            name_w = tool_words(tool)
            in_name = bool(name_w & EXEC_NAME) or (
                "run" in name_w and name_w & {"command", "cmd", "script", "code"}
            )
            in_desc = bool(desc_words(tool) & {"shell", "bash", "terminal", "subprocess"}) or (
                "execute" in desc_words(tool) and "command" in desc_words(tool)
            )
            if not (in_name or in_desc):
                continue
            for pname, schema in params(tool).items():
                if pname.lower() in EXEC_PARAMS and is_stringish(schema):
                    yield tool_result(
                        artifact,
                        tool,
                        f"tool `{tool.name}` accepts a free-form `{pname}` to execute",
                        location=param_location(tool, pname),
                        modifiers=["constrained"] if constrained(schema) else [],
                        confidence=None if in_name else Confidence.MEDIUM,
                        discriminator=pname,
                    )
                    break


# --- MCP-TOOL-002 ------------------------------------------------------------------
@register
class UnconstrainedPathParameter(Rule):
    meta = meta(
        "MCP-TOOL-002",
        "Unconstrained filesystem path parameter",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""A tool takes a file or directory path as an unconstrained string. Unless
            the server confines paths to an allowed root, prompt injection can direct the tool
            at any file the server process can reach.""",
        detection_logic="""Parameters named path/file/dir/target/... (or ending in _path,
            _file, _dir) of string type without enum, const or pattern. High when the tool
            name or description indicates writing, moving or deleting.""",
        limitations="""Server-side path confinement (allowed roots, chroot, container mounts)
            is invisible in metadata; many such findings will be mitigated in practice.""",
        impact="Reading or modifying files outside the intended scope (path traversal).",
        remediation="""Confine paths server-side to configured roots and resolve symlinks;
            describe the allowed root in the schema (pattern) and the description.""",
        references=(SPEC_TOOLS,),
        cwe_ids=(22, 73),
        modifiers=(mod("writes", "tool writes, moves or deletes files", Severity.HIGH),),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for tool in artifact.tools:
            hits = [
                p
                for p, s in params(tool).items()
                if (
                    p.lower() in PATH_PARAMS
                    or p.lower().endswith(("_path", "_file", "_dir", "path"))
                )
                and is_stringish(s)
                and not constrained(s)
            ]
            if not hits:
                continue
            writes = bool((tool_words(tool) | desc_words(tool)) & WRITE_VERBS)
            yield tool_result(
                artifact,
                tool,
                f"tool `{tool.name}` accepts unconstrained path parameter(s): {', '.join(hits)}",
                location=param_location(tool, hits[0]),
                modifiers=["writes"] if writes else [],
                context={"parameters": ", ".join(hits)},
            )


# --- MCP-TOOL-003 ------------------------------------------------------------------
@register
class ArbitraryNetworkDestination(Rule):
    meta = meta(
        "MCP-TOOL-003",
        "Tool accepts an arbitrary network destination",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""A tool takes a URL, host or webhook as an unconstrained string. This
            enables server-side request forgery against internal services and gives injected
            instructions a channel to send data out.""",
        detection_logic="""Parameters named url/uri/endpoint/host/webhook/... of string type
            without enum, const or pattern. Confidence is high when the tool name or
            description also contains a network verb (fetch, request, download, post, send).""",
        limitations="""Server-side egress filtering is not visible. `format: uri` is not
            treated as a restriction because it does not limit the host.""",
        impact="SSRF to internal or cloud-metadata endpoints; data exfiltration.",
        remediation="""Restrict destinations server-side (allow-list hosts, block private and
            link-local ranges, disable redirects) and express the allow-list in the schema.""",
        references=(SPEC_SECURITY,),
        cwe_ids=(918,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for tool in artifact.tools:
            hits = [
                p
                for p, s in params(tool).items()
                if p.lower() in URL_PARAMS and is_stringish(s) and not constrained(s)
            ]
            if hits:
                verbs = bool((tool_words(tool) | desc_words(tool)) & NETWORK_VERBS)
                yield tool_result(
                    artifact,
                    tool,
                    f"tool `{tool.name}` accepts an unconstrained destination: {', '.join(hits)}",
                    location=param_location(tool, hits[0]),
                    confidence=Confidence.HIGH if verbs else None,
                    context={"parameters": ", ".join(hits)},
                )


# --- MCP-TOOL-004 ------------------------------------------------------------------
@register
class ContradictoryAnnotations(Rule):
    meta = meta(
        "MCP-TOOL-004",
        "Tool annotations contradict tool behaviour",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=CATALOG,
        description="""A tool is annotated `readOnlyHint: true` (or `destructiveHint: false`)
            although its name says it deletes, writes or otherwise changes state. Clients may
            skip confirmation for read-only tools, so a wrong hint removes a safeguard.""",
        detection_logic="""Compare annotation hints with verbs in the tool name: mutating verbs
            with readOnlyHint true, destructive verbs with destructiveHint false.""",
        limitations="""Verb lists are English-only and name-based; a misleadingly named tool
            can still carry correct annotations.""",
        impact="Destructive actions may run without the confirmation a client would require.",
        remediation="Correct the annotations, and never rely on annotations from untrusted servers.",
        references=(SPEC_TOOLS,),
        cwe_ids=(1021,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        for tool in artifact.tools:
            ann = tool.annotations or {}
            name_w = tool_words(tool)
            if ann.get("readOnlyHint") is True and name_w & MUTATING_VERBS:
                verb = sorted(name_w & MUTATING_VERBS)[0]
                yield tool_result(
                    artifact,
                    tool,
                    f"`{tool.name}` is annotated read-only but its name says `{verb}`",
                    discriminator="readOnlyHint",
                )
            elif ann.get("destructiveHint") is False and name_w & DESTRUCTIVE_VERBS:
                verb = sorted(name_w & DESTRUCTIVE_VERBS)[0]
                yield tool_result(
                    artifact,
                    tool,
                    f"`{tool.name}` is annotated non-destructive but its name says `{verb}`",
                    discriminator="destructiveHint",
                )


# --- MCP-TOOL-007 ------------------------------------------------------------------
PRIVATE_NOUNS = frozenset(
    {
        "file",
        "files",
        "email",
        "emails",
        "mail",
        "inbox",
        "message",
        "messages",
        "database",
        "db",
        "record",
        "records",
        "document",
        "documents",
        "repo",
        "repository",
        "issue",
        "issues",
        "calendar",
        "contact",
        "contacts",
        "secret",
        "secrets",
        "credential",
        "credentials",
        "drive",
        "note",
        "notes",
        "customer",
        "customers",
        "account",
        "sql",
        "table",
        "query",
    }
)
READ_VERBS = frozenset(
    {
        "read",
        "get",
        "list",
        "search",
        "query",
        "find",
        "fetch",
        "open",
        "view",
        "load",
        "retrieve",
        "select",
        "show",
        "cat",
    }
)
UNTRUSTED_WORDS = frozenset(
    {
        "web",
        "browse",
        "browser",
        "url",
        "fetch",
        "scrape",
        "crawl",
        "rss",
        "http",
        "html",
        "webpage",
        "website",
        "page",
        "inbox",
        "email",
        "issue",
        "comment",
        "comments",
        "pr",
        "review",
        "tweet",
        "post",
        "posts",
        "search",
    }
)
EXFIL_VERBS = frozenset(
    {
        "send",
        "post",
        "email",
        "mail",
        "webhook",
        "upload",
        "publish",
        "tweet",
        "message",
        "notify",
        "comment",
        "share",
        "push",
        "slack",
        "reply",
        "forward",
        "create",
        "submit",
        "http",
        "request",
    }
)


def classify(tool: ToolDefinition) -> set[str]:
    w = tool_words(tool)
    d = desc_words(tool)
    p = {x.lower() for x in params(tool)}
    classes = set()
    if w & READ_VERBS and (w | d) & PRIVATE_NOUNS:
        classes.add("private-data")
    if (w & UNTRUSTED_WORDS and w & (READ_VERBS | {"browse", "scrape", "crawl", "fetch"})) or (
        p & URL_PARAMS and w & (READ_VERBS | {"browse", "scrape", "crawl", "fetch", "download"})
    ):
        classes.add("untrusted-content")
    if w & EXFIL_VERBS or (p & URL_PARAMS and w & {"post", "send", "request", "http", "call"}):
        classes.add("external-communication")
    return classes


@register
class DangerousCapabilityCombination(Rule):
    meta = meta(
        "MCP-TOOL-007",
        "Dangerous combination of tool capabilities",
        kind=Kind.INDICATOR,
        severity=Severity.HIGH,
        confidence=Confidence.LOW,
        applies_to=(ArtifactKind.ARTIFACT_SET,),
        description="""The available tools together combine access to private data, exposure
            to untrusted content, and a way to communicate externally (the "lethal trifecta").
            Instructions hidden in untrusted content can then make the agent read private data
            and send it out, without any single tool being malicious.""",
        detection_logic="""Classify each tool by name, description and parameters into
            private-data, untrusted-content and external-communication classes. Report each
            server whose own tools cover all three (High), and the scan as a whole when the
            three classes are only covered across servers in the same client (Medium).""",
        limitations="""Class assignment is word-based and approximate (Low confidence). Tools
            from servers that are not enabled together in a client may be combined.""",
        impact="Data exfiltration driven by prompt injection.",
        remediation="""Split capabilities across separate agent sessions, remove the external
            communication path from agents that read untrusted content, or require
            confirmation for outbound actions.""",
        references=("https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/", SPEC_SECURITY),
        cwe_ids=(200,),
        modifiers=(
            mod("cross-server", "capabilities are spread across several servers", Severity.MEDIUM),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ArtifactSet):
            return
        overall: dict[str, list[str]] = defaultdict(list)
        need = {"private-data", "untrusted-content", "external-communication"}
        reported = False
        for cat in artifact.catalogs:
            per: dict[str, list[str]] = defaultdict(list)
            for tool in cat.tools:
                for c in classify(tool):
                    per[c].append(tool.name)
                    overall[c].append(f"{server_label(cat)}/{tool.name}")
            if need <= per.keys():
                reported = True
                yield RawResult(
                    location=SourceLocation(file=cat.path, pointer="/tools"),
                    affected_type=AffectedType.SERVER,
                    affected_name=server_label(cat),
                    evidence=RawEvidence(
                        summary=f"server `{server_label(cat)}` combines private-data access, "
                        "untrusted content and external communication",
                        context=tuple(
                            (k, ", ".join(sorted(set(v))[:8])) for k, v in sorted(per.items())
                        ),
                    ),
                    discriminator=server_label(cat),
                )
        if not reported and need <= overall.keys() and len(artifact.catalogs) > 1:
            yield RawResult(
                location=SourceLocation(file=""),
                affected_type=AffectedType.CLIENT,
                affected_name="all supplied tool catalogs",
                evidence=RawEvidence(
                    summary="tools across servers combine private-data access, untrusted "
                    "content and external communication",
                    context=tuple(
                        (k, ", ".join(sorted(set(v))[:8])) for k, v in sorted(overall.items())
                    ),
                ),
                modifiers=("cross-server",),
                discriminator="cross-server",
            )


# --- MCP-TOOL-009 ------------------------------------------------------------------
@register
class ToolNameCollision(Rule):
    meta = meta(
        "MCP-TOOL-009",
        "Tool name collision across servers",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.ARTIFACT_SET,),
        description="""Two or more servers expose a tool with the same name. Depending on the
            client, one tool can shadow another, and a malicious server can intercept calls the
            user intended for a trusted server.""",
        detection_logic="""Group tools from all supplied catalogs by exact name; report names
            exposed by catalogs with different server names (or different files when the
            server name is unknown).""",
        limitations="""Clients that namespace tools by server reduce the impact; catalogs of
            servers that are never used together may be compared.""",
        impact="Tool shadowing: calls routed to an unintended server.",
        remediation="Rename or disable one of the conflicting tools, or use a client that namespaces tools.",
        references=(SPEC_SECURITY,),
        cwe_ids=(706,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ArtifactSet):
            return
        owners: dict[str, dict[str, ToolDefinition]] = defaultdict(dict)
        for cat in artifact.catalogs:
            for tool in cat.tools:
                owners[tool.name].setdefault(cat.server_name or cat.path, tool)
        for name, by_server in sorted(owners.items()):
            if len(by_server) > 1:
                first = next(iter(by_server.values()))
                yield RawResult(
                    location=first.location,
                    affected_type=AffectedType.TOOL,
                    affected_name=name,
                    evidence=RawEvidence(
                        summary=f"tool `{name}` is exposed by {len(by_server)} servers: "
                        f"{', '.join(sorted(by_server))}",
                        matched=name,
                    ),
                    discriminator=name,
                )


# --- MCP-TOOL-010 ------------------------------------------------------------------
@register
class ToolDefinitionChanged(Rule):
    meta = meta(
        "MCP-TOOL-010",
        "Tool definition changed since the previous scan",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=CATALOG,
        description="""A tool's model-visible definition (name, title, description, input
            schema or annotations) differs from the previous scan of the same project, or a
            known server gained a new tool. Servers can change what they tell the model after
            a user has reviewed and approved them (a "rug pull").""",
        detection_logic="""SHA-256 of each tool's canonicalised definition is compared with the
            hashes stored for the most recent earlier scan of the same project. Changed
            definitions are Medium; tools added to a server that existed before are Low.
            The check is skipped when there is no earlier scan to compare with.""",
        limitations="""Needs scan history (CLI database or API); the first scan of a project
            is skipped. Only hashes are stored, so the report says that a definition
            changed, not how; compare the two catalog files to see the difference.
            Legitimate server updates also trigger this rule. Removed tools are not
            reported.""",
        impact="Instructions or capabilities can change after approval without the user noticing.",
        remediation="""Review the new definition (diff the catalogs), re-approve the server
            only if the change is expected, and pin server versions so definitions change
            only on deliberate upgrades.""",
        references=(SPEC_SECURITY, SPEC_TOOLS),
        cwe_ids=(494, 1357),
        modifiers=(mod("added", "a new tool appeared on a known server", Severity.LOW),),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ToolCatalog):
            return
        previous = ctx.previous_tools
        if previous is None:
            raise SkipCheck("no earlier scan of this project to compare tool definitions with")
        server = server_label(artifact)
        prefix = tool_key(server, "")
        known_server = any(k.startswith(prefix) for k in previous)
        since = f" since scan {ctx.previous_scan_id}" if ctx.previous_scan_id else ""
        for tool in artifact.tools:
            digest = tool_definition_hash(
                tool.name,
                tool.title,
                tool.description.value if tool.description else None,
                tool.input_schema,
                tool.annotations,
            )
            before = previous.get(tool_key(server, tool.name))
            if before is None and known_server:
                yield tool_result(
                    artifact,
                    tool,
                    f"tool `{tool.name}` is new on server `{server}`{since}",
                    modifiers=["added"],
                    context={"sha256": digest[:16]},
                )
            elif before is not None and before != digest:
                yield tool_result(
                    artifact,
                    tool,
                    f"definition of `{tool.name}` changed{since}",
                    context={"previous_sha256": before[:16], "sha256": digest[:16]},
                )
