"""TRN: transport security of remote (HTTP) MCP servers.

URLs are parsed with urllib.parse (pure string parsing); hostnames are never
resolved in static mode.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from urllib.parse import SplitResult, parse_qsl, urlsplit

from mcpaudit.core.artifacts import (
    Artifact,
    ServerDefinition,
    ValueKind,
    classify_value,
    contains_reference,
)
from mcpaudit.core.enums import ArtifactKind, Confidence, Kind, Severity, Transport
from mcpaudit.core.redaction import is_sensitive_key
from mcpaudit.core.registry import register
from mcpaudit.core.rule import RawResult, Rule, RuleContext
from mcpaudit.rules._common import command_line, is_placeholder, server_result
from mcpaudit.rules._meta import (
    HTTP,
    SPEC_AUTH,
    SPEC_DEPRECATED,
    SPEC_SECURITY,
    SPEC_TRANSPORTS,
    meta,
    mod,
)

SERVER = (ArtifactKind.SERVER,)
LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})
METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "metadata.azure.com",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
METADATA_IPS = frozenset(
    {
        ipaddress.ip_address(x)
        for x in (
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
            "169.254.169.123",
        )
    }
)
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def split(url: str) -> SplitResult | None:
    try:
        parts = urlsplit(url.strip())
        _ = parts.port  # raises ValueError for invalid ports
    except ValueError:
        return None
    return parts


def host_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_loopback(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h in LOOPBACK_NAMES or h.endswith(".localhost"):
        return True
    ip = host_ip(h)
    return ip is not None and ip.is_loopback


def _url(server: ServerDefinition) -> str | None:
    return server.url.value if server.url is not None else None


# --- MCP-TRN-001 -------------------------------------------------------------------
@register
class PlaintextHttp(Rule):
    meta = meta(
        "MCP-TRN-001",
        "Remote MCP server over plaintext HTTP",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""A remote MCP server is reached over http:// (or ws://) to a non-loopback
            host. Requests, responses, tool results and any credentials or OAuth tokens travel
            unencrypted and can be read or modified on the network.""",
        detection_logic="""Parse the server URL; scheme http or ws with a host that is not
            loopback (localhost, 127.0.0.0/8, ::1). Loopback URLs are Informational.""",
        limitations="""A TLS-terminating proxy on the same host is not visible. Hostnames are
            not resolved, so a name that resolves to loopback is still reported.""",
        impact="Interception or tampering of MCP traffic, including access tokens.",
        remediation="Use https:// endpoints; the MCP authorization spec requires HTTPS for remote servers.",
        references=(SPEC_TRANSPORTS, SPEC_AUTH),
        cwe_ids=(319,),
        transports=HTTP | {Transport.UNKNOWN},
        modifiers=(
            mod("loopback", "plaintext to a loopback address stays on this machine", Severity.INFO),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition) or artifact.url is None:
            return
        parts = split(artifact.url.value)
        if parts is None or parts.scheme.lower() not in ("http", "ws") or not parts.hostname:
            return
        loop = is_loopback(parts.hostname)
        yield server_result(
            artifact,
            f"server URL uses {parts.scheme}:// to {parts.hostname}",
            location=artifact.url.location,
            matched=f"{parts.scheme}://{parts.netloc}",
            modifiers=["loopback"] if loop else [],
        )


# --- MCP-TRN-002 -------------------------------------------------------------------
@register
class CredentialInUrl(Rule):
    meta = meta(
        "MCP-TRN-002",
        "Credential in server URL query string or user part",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The remote server URL carries a credential in its query string
            (?api_key=..., ?token=...) or as the URL's user part. URLs are logged by proxies,
            servers and clients, and appear in browser and shell history.""",
        detection_logic="""Parse the URL; report query parameters with sensitive names and
            literal, non-placeholder values, and a user part used without a password (a token
            as username). user:password pairs are reported by MCP-SEC-004.""",
        limitations="Credentials in path segments (`/v1/<token>/mcp`) are not detected.",
        impact="Credential disclosure through logs and history.",
        remediation="Send credentials in an Authorization header via `${VAR}` references, or use OAuth.",
        references=(SPEC_AUTH,),
        cwe_ids=(598,),
        transports=HTTP | {Transport.UNKNOWN},
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition) or artifact.url is None:
            return
        parts = split(artifact.url.value)
        if parts is None:
            return
        for key, value in parse_qsl(parts.query, keep_blank_values=False):
            if (
                (is_sensitive_key(key) or key.lower() in ("key", "sig", "code"))
                and classify_value(value) is ValueKind.LITERAL
                and not is_placeholder(value)
            ):
                yield server_result(
                    artifact,
                    f"URL query parameter `{key}` carries a credential",
                    location=artifact.url.location,
                    matched_secret=value,
                    discriminator=f"q:{key}",
                )
        if (
            parts.username
            and parts.password is None
            and len(parts.username) >= 16
            and not is_placeholder(parts.username)
        ):
            yield server_result(
                artifact,
                "URL user part carries a token",
                location=artifact.url.location,
                matched_secret=parts.username,
                discriminator="userinfo",
            )


# --- MCP-TRN-003 -------------------------------------------------------------------
@register
class DeprecatedSse(Rule):
    meta = meta(
        "MCP-TRN-003",
        "Deprecated HTTP+SSE transport",
        kind=Kind.OBSERVATION,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The server uses the HTTP+SSE transport, deprecated since protocol
            revision 2025-03-26 in favour of Streamable HTTP. Deprecated transports receive
            fewer security fixes and may be removed from clients.""",
        detection_logic="""Declared transport is `sse` (high confidence), or an untyped remote
            URL ends in `/sse` (medium confidence).""",
        limitations="The /sse path heuristic can match servers that support both transports.",
        impact="Reliance on a transport scheduled for removal.",
        remediation="Migrate to the server's Streamable HTTP endpoint.",
        references=(SPEC_DEPRECATED, SPEC_TRANSPORTS),
        cwe_ids=(1104,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition) or artifact.url is None:
            return
        declared = artifact.raw.get("type", artifact.raw.get("transport"))
        if artifact.transport is Transport.SSE:
            conf = None if declared is not None else Confidence.MEDIUM
            yield server_result(
                artifact,
                "server uses the deprecated HTTP+SSE transport",
                location=artifact.url.location,
                matched="sse",
                confidence=conf,
            )
        elif declared is None and artifact.url.value.rstrip("/").lower().endswith("/sse"):
            yield server_result(
                artifact,
                "server URL ends in /sse (likely the deprecated HTTP+SSE transport)",
                location=artifact.url.location,
                matched=artifact.url.value,
                confidence=Confidence.MEDIUM,
            )


# --- MCP-TRN-004 (P1) --------------------------------------------------------------
_BIND_FLAGS = frozenset(
    {
        "--host",
        "--bind",
        "--listen",
        "--address",
        "--addr",
        "-H",
        "--hostname",
        "--interface",
        "--ip",
    }
)
_BIND_ENV = frozenset(
    {
        "HOST",
        "BIND",
        "BIND_ADDRESS",
        "LISTEN_ADDRESS",
        "MCP_HOST",
        "SERVER_HOST",
        "UVICORN_HOST",
        "FASTMCP_HOST",
        "HOSTNAME_BIND",
    }
)
# Values the rule detects in scanned configs; nothing here binds a socket.
_ALL_INTERFACES = frozenset({"0.0.0.0", "::", "[::]", "*", "0"})  # noqa: S104  # nosec B104


@register
class BindAllInterfaces(Rule):
    meta = meta(
        "MCP-TRN-004",
        "Locally launched server listens on all interfaces",
        kind=Kind.INDICATOR,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        applies_to=SERVER,
        description="""A locally launched server is configured to listen on 0.0.0.0 / :: (all
            network interfaces). Anyone on the network, and web pages via DNS rebinding, may
            reach an HTTP MCP server meant only for this machine.""",
        detection_logic="""Launch arguments such as --host/--bind/--listen, or environment
            variables such as HOST/MCP_HOST/FASTMCP_HOST, set to an all-interfaces address.""",
        limitations="""Flag and variable names vary by server; stdio-only servers ignore them.
            Host firewall rules are not visible.""",
        impact="Remote access to local tools without the user's knowledge.",
        remediation="Bind to 127.0.0.1, require authentication, and validate the Origin header.",
        references=(SPEC_SECURITY, SPEC_TRANSPORTS),
        cwe_ids=(1327,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition):
            return
        for key, cv in artifact.env:
            if key.upper() in _BIND_ENV and cv.value.strip() in _ALL_INTERFACES:
                yield server_result(
                    artifact,
                    f"{key}={cv.value} listens on all interfaces",
                    location=cv.location,
                    matched=f"{key}={cv.value}",
                    discriminator=key,
                )
        cl = command_line(artifact)
        if cl is None:
            return
        toks = cl.args_after_argv0
        for i, tok in enumerate(toks):
            flag, _, value = tok.text.partition("=")
            if not value and i + 1 < len(toks):
                value = toks[i + 1].text
            if flag in _BIND_FLAGS and value.strip() in _ALL_INTERFACES:
                loc = tok.origin.location if tok.origin else cl.location
                yield server_result(
                    artifact,
                    f"`{flag} {value}` listens on all interfaces",
                    location=loc,
                    matched=f"{flag} {value}",
                    discriminator=flag,
                )


# --- MCP-TRN-005 -------------------------------------------------------------------
@register
class InternalAddress(Rule):
    meta = meta(
        "MCP-TRN-005",
        "Server URL targets a link-local or cloud metadata address",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The remote server URL points at a link-local or cloud instance-metadata
            address (169.254.169.254, metadata.google.internal, fe80::/10). No legitimate MCP
            server lives there; such a URL indicates a tampered config or an attempt to make
            the client fetch cloud credentials. Private-network addresses are reported as
            Informational.""",
        detection_logic="""Parse the URL host; classify IP literals (including IPv4-mapped
            IPv6) and known metadata hostnames. RFC 1918, CGNAT and unique-local addresses are
            Informational.""",
        limitations="""Hostnames are not resolved, so a public name that resolves to an
            internal address is not detected statically.""",
        impact="Exposure of cloud instance credentials; unexpected internal requests.",
        remediation="Remove the entry and investigate how it was added.",
        references=(SPEC_SECURITY,),
        cwe_ids=(918,),
        transports=HTTP | {Transport.UNKNOWN},
        modifiers=(mod("private-network", "address is on a private network", Severity.INFO),),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition) or artifact.url is None:
            return
        parts = split(artifact.url.value)
        if parts is None or not parts.hostname:
            return
        host = parts.hostname.lower().rstrip(".")
        ip = host_ip(host)
        if host in METADATA_HOSTS or (ip is not None and (ip in METADATA_IPS or ip.is_link_local)):
            yield server_result(
                artifact,
                f"server URL targets a link-local/metadata address: {host}",
                location=artifact.url.location,
                matched=host,
            )
        elif ip is not None and not ip.is_loopback and (ip.is_private or ip in CGNAT):
            yield server_result(
                artifact,
                f"server URL targets a private-network address: {host}",
                location=artifact.url.location,
                matched=host,
                modifiers=["private-network"],
            )


# --- MCP-TRN-006 -------------------------------------------------------------------
ALLOWED_SCHEMES = {"http", "https", "ws", "wss"}
EXTRA_SCHEMES = {"vscode": {"unix", "pipe"}}


@register
class MalformedUrl(Rule):
    meta = meta(
        "MCP-TRN-006",
        "Malformed or unsupported server URL",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=SERVER,
        description="""The remote server URL is malformed, uses an unexpected scheme
            (javascript:, file:, ftp:), contains whitespace or control characters, puts a
            hostname-like string in the user part (`https://trusted.com@evil.com`), or uses a
            mixed-script internationalised hostname. These are classic URL-confusion tricks that
            make a reviewer misread the real destination.""",
        detection_logic="""Parse with urllib.parse. Report invalid ports, missing hosts,
            schemes outside http/https/ws/wss (plus unix/pipe for VS Code), whitespace/control
            characters, dotted user parts, and non-ASCII or punycode hostnames. URLs built from
            references are only checked for their literal parts.""",
        limitations="""Homoglyph detection is coarse (any non-ASCII or xn-- label is
            reported); legitimate IDN hosts will match.""",
        impact="The client connects somewhere other than the reviewer believes.",
        remediation="Use a plain, absolute https:// URL with an ASCII hostname.",
        references=(SPEC_SECURITY, "https://url.spec.whatwg.org/"),
        cwe_ids=(20, 1021),
        transports=HTTP | {Transport.UNKNOWN},
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition) or artifact.url is None:
            return
        raw = artifact.url.value
        if classify_value(raw) is not ValueKind.LITERAL:
            return
        problem = None
        if re.search(r"[\s\x00-\x1f\x7f]", raw):
            problem = "URL contains whitespace or control characters"
        else:
            parts = split(raw)
            allowed = ALLOWED_SCHEMES | EXTRA_SCHEMES.get(artifact.client_format, set())
            if parts is None:
                problem = "URL cannot be parsed (invalid port or brackets)"
            elif parts.scheme.lower() not in allowed:
                problem = f"unsupported URL scheme `{parts.scheme or '(none)'}`"
            elif (
                parts.scheme.lower() in ALLOWED_SCHEMES
                and not parts.hostname
                and not contains_reference(raw)
            ):
                problem = "URL has no host"
            elif parts.username and "." in parts.username and parts.password is None:
                problem = f"URL user part `{parts.username}` looks like a hostname"
            elif parts.hostname and (not parts.hostname.isascii() or "xn--" in parts.hostname):
                problem = f"hostname `{parts.hostname}` is internationalised (possible look-alike)"
        if problem:
            yield server_result(
                artifact, problem, location=artifact.url.location, matched=raw[:200]
            )


# --- MCP-TRN-007 -------------------------------------------------------------------
@register
class AuthenticationNotConfigured(Rule):
    meta = meta(
        "MCP-TRN-007",
        "No client-side authentication configured for remote server",
        kind=Kind.OBSERVATION,
        severity=Severity.INFO,
        confidence=Confidence.LOW,
        applies_to=SERVER,
        description="""The remote server definition has no Authorization/API-key header, no
            OAuth settings and no credential in the URL. Many servers negotiate OAuth at
            runtime, so this is not a weakness by itself; it marks the server for a check that
            it really requires authentication.""",
        detection_logic="""HTTP-transport server without headers, `oauth`/`auth` settings,
            `headersHelper`, or URL credentials. Never applied to stdio servers, which take
            credentials from the environment.""",
        limitations="""Static analysis cannot tell whether the server requires OAuth; live
            metadata mode (planned) will confirm unauthenticated access.""",
        impact="If the server does not require authentication, anyone can use its tools.",
        remediation="Confirm the server enforces OAuth 2.1 per the MCP authorization spec, or configure credentials.",
        references=(SPEC_AUTH,),
        cwe_ids=(306,),
        transports=HTTP,
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, ServerDefinition) or artifact.url is None:
            return
        if artifact.headers or any(
            k in artifact.raw
            for k in (
                "oauth",
                "auth",
                "headersHelper",
                "oauthClientId",
                "bearer_token_env_var",
                "bearer_token",
            )
        ):
            return
        parts = split(artifact.url.value)
        if parts is not None and (
            parts.username or "key" in parts.query.lower() or "token" in parts.query.lower()
        ):
            return
        if parts is not None and parts.hostname and is_loopback(parts.hostname):
            return
        yield server_result(
            artifact,
            "no authentication is configured for this remote server",
            location=artifact.url.location,
        )
