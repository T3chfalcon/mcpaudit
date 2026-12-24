"""AUTH: OAuth configuration for HTTP-based MCP servers.

Applies to OAuth metadata documents (authorization server metadata, protected
resource metadata, client metadata) and to `oauth` blocks of HTTP server
definitions. Never applied to stdio servers: the MCP spec says stdio
implementations should take credentials from the environment instead.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from mcpaudit.core.artifacts import Artifact, OAuthMetadata, ServerDefinition, escape_pointer
from mcpaudit.core.enums import AffectedType, ArtifactKind, Confidence, Kind, Severity
from mcpaudit.core.models import SourceLocation
from mcpaudit.core.registry import register
from mcpaudit.core.rule import RawEvidence, RawResult, Rule, RuleContext
from mcpaudit.rules._meta import HTTP, SPEC_AUTH, SPEC_AUTH_SECURITY, SPEC_DEPRECATED, meta, mod
from mcpaudit.rules.trn import is_loopback, split

OAUTH = (ArtifactKind.OAUTH_METADATA, ArtifactKind.SERVER)


def _oauth_block(server: ServerDefinition) -> dict[str, Any] | None:
    block = server.raw.get("oauth")
    return block if isinstance(block, dict) else None


def redirect_uris(artifact: Artifact) -> Iterator[tuple[str, SourceLocation, str]]:
    """Yield (uri, location, owner) from client metadata or server oauth blocks."""
    if isinstance(artifact, OAuthMetadata) and artifact.metadata_type == "client":
        for i, uri in enumerate(artifact.data.get("redirect_uris") or []):
            if isinstance(uri, str):
                yield (
                    uri,
                    SourceLocation(file=artifact.path, pointer=f"/redirect_uris/{i}"),
                    artifact.path,
                )
    elif isinstance(artifact, ServerDefinition):
        block = _oauth_block(artifact)
        if block is None:
            return
        base = artifact.location.pointer + "/oauth"
        for key in ("redirectUri", "redirect_uri", "callbackUrl"):
            if isinstance(block.get(key), str):
                yield (
                    block[key],
                    SourceLocation(file=artifact.file, pointer=f"{base}/{key}"),
                    artifact.name,
                )
        for key in ("redirectUris", "redirect_uris"):
            for i, uri in enumerate(block.get(key) or []):
                if isinstance(uri, str):
                    yield (
                        uri,
                        SourceLocation(file=artifact.file, pointer=f"{base}/{key}/{i}"),
                        artifact.name,
                    )


def _result(
    artifact: Artifact,
    loc: SourceLocation,
    owner: str,
    summary: str,
    matched: str,
    modifiers: tuple[str, ...] = (),
    discriminator: str = "",
) -> RawResult:
    kind = AffectedType.SERVER if isinstance(artifact, ServerDefinition) else AffectedType.OAUTH
    return RawResult(
        location=loc,
        affected_type=kind,
        affected_name=owner,
        evidence=RawEvidence(summary=summary, matched=matched[:300]),
        modifiers=modifiers,
        discriminator=discriminator or loc.pointer,
    )


# --- MCP-AUTH-001 ------------------------------------------------------------------
@register
class InsecureRedirectUri(Rule):
    meta = meta(
        "MCP-AUTH-001",
        "OAuth redirect URI is neither HTTPS nor localhost",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=OAUTH,
        description="""An OAuth redirect URI uses plain http to a non-loopback host (or a
            custom scheme). The MCP authorization spec requires redirect URIs to be localhost or
            HTTPS; otherwise authorization codes can be intercepted in transit or by another
            app registered for the same scheme.""",
        detection_logic="""Check `redirect_uris` in client metadata documents and redirect
            settings in server `oauth` blocks. http/ws to non-loopback hosts is High; custom
            (private-use) schemes are Medium.""",
        limitations="""Redirect URIs registered only at the authorization server (not in a
            scanned file) are not visible.""",
        impact="Authorization code interception and account takeover.",
        remediation="Use https:// redirect URIs, or http://127.0.0.1:<port>/ for native clients.",
        references=(SPEC_AUTH_SECURITY, "https://www.rfc-editor.org/rfc/rfc8252"),
        cwe_ids=(601, 319),
        transports=HTTP,
        modifiers=(
            mod(
                "custom-scheme",
                "private-use URI scheme instead of HTTPS/localhost",
                Severity.MEDIUM,
            ),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        for uri, loc, owner in redirect_uris(artifact):
            parts = split(uri)
            if parts is None or "*" in uri:
                continue  # malformed or wildcard: AUTH-002 / TRN-006 territory
            scheme = parts.scheme.lower()
            if scheme == "https" or (
                scheme == "http" and parts.hostname and is_loopback(parts.hostname)
            ):
                continue
            mods: tuple[str, ...] = ("custom-scheme",) if scheme not in ("http", "ws") else ()
            yield _result(
                artifact, loc, owner, f"redirect URI `{uri}` is not HTTPS or localhost", uri, mods
            )


# --- MCP-AUTH-002 ------------------------------------------------------------------
@register
class WildcardRedirectUri(Rule):
    meta = meta(
        "MCP-AUTH-002",
        "Wildcard OAuth redirect URI",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=OAUTH,
        description="""A redirect URI contains a wildcard. Authorization servers must match
            redirect URIs exactly; patterns let an attacker-controlled path or subdomain
            receive authorization codes.""",
        detection_logic="Any `*` in a configured redirect URI.",
        limitations="Server-side pattern matching configured outside scanned files is not visible.",
        impact="Authorization codes delivered to attacker-controlled locations.",
        remediation="Register each exact redirect URI.",
        references=(SPEC_AUTH_SECURITY,),
        cwe_ids=(601,),
        transports=HTTP,
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        for uri, loc, owner in redirect_uris(artifact):
            if "*" in uri:
                yield _result(
                    artifact, loc, owner, f"redirect URI `{uri}` contains a wildcard", uri
                )


# --- MCP-AUTH-003 ------------------------------------------------------------------
@register
class MissingPkce(Rule):
    meta = meta(
        "MCP-AUTH-003",
        "Authorization server metadata lacks PKCE S256",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.OAUTH_METADATA,),
        description="""Authorization server metadata does not advertise PKCE with S256
            (`code_challenge_methods_supported`). The MCP spec requires clients to refuse to
            proceed when the field is absent, so compliant clients cannot authorize, and
            non-compliant ones are exposed to code interception.""",
        detection_logic="""For authorization-server metadata: field absent, not a list, or
            without "S256". Advertising "plain" alongside S256 is reported at Low.""",
        limitations="Actual enforcement by the server is not tested (static analysis).",
        impact="Authorization code interception; interoperability failure with compliant clients.",
        remediation="Support PKCE with S256 and advertise it in code_challenge_methods_supported.",
        references=(SPEC_AUTH_SECURITY, "https://www.rfc-editor.org/rfc/rfc7636"),
        cwe_ids=(345,),
        modifiers=(
            mod("plain-allowed", "S256 is supported but plain is also allowed", Severity.LOW),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if (
            not isinstance(artifact, OAuthMetadata)
            or artifact.metadata_type != "authorization_server"
        ):
            return
        methods = artifact.data.get("code_challenge_methods_supported")
        loc = SourceLocation(file=artifact.path, pointer="/code_challenge_methods_supported")
        issuer = str(artifact.data.get("issuer", artifact.path))
        if not isinstance(methods, list):
            yield _result(
                artifact,
                artifact.location,
                issuer,
                "code_challenge_methods_supported is missing",
                "code_challenge_methods_supported",
            )
        elif "S256" not in methods:
            yield _result(
                artifact, loc, issuer, f"PKCE methods {methods} do not include S256", str(methods)
            )
        elif "plain" in methods:
            yield _result(
                artifact,
                loc,
                issuer,
                "PKCE `plain` method is advertised alongside S256",
                str(methods),
                ("plain-allowed",),
            )


# --- MCP-AUTH-005 ------------------------------------------------------------------
AS_URL_FIELDS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "registration_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "userinfo_endpoint",
    "device_authorization_endpoint",
    "pushed_authorization_request_endpoint",
)


def _endpoints(artifact: Artifact) -> Iterator[tuple[str, str, str]]:
    """Yield (field label, url, pointer)."""
    if isinstance(artifact, OAuthMetadata):
        data = artifact.data
        if artifact.metadata_type == "authorization_server":
            for f in AS_URL_FIELDS:
                if isinstance(data.get(f), str):
                    yield f, data[f], f"/{f}"
        elif artifact.metadata_type == "protected_resource":
            if isinstance(data.get("resource"), str):
                yield "resource", data["resource"], "/resource"
            for i, s in enumerate(data.get("authorization_servers") or []):
                if isinstance(s, str):
                    yield "authorization_servers", s, f"/authorization_servers/{i}"
    elif isinstance(artifact, ServerDefinition):
        block = _oauth_block(artifact)
        if block:
            for key in ("authServerMetadataUrl", "authorizationUrl", "tokenUrl", "issuer"):
                if isinstance(block.get(key), str):
                    yield (
                        key,
                        block[key],
                        f"{artifact.location.pointer}/oauth/{escape_pointer(key)}",
                    )


@register
class InsecureAuthEndpoint(Rule):
    meta = meta(
        "MCP-AUTH-005",
        "OAuth endpoint not served over HTTPS",
        kind=Kind.FINDING,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        applies_to=OAUTH,
        description="""An authorization server issuer/endpoint, a protected-resource
            identifier, or an OAuth metadata URL in a client config is not HTTPS. The MCP spec
            requires all authorization server endpoints to be served over HTTPS; tokens and
            codes would otherwise cross the network in clear text.""",
        detection_logic="""Parse each URL field of authorization-server metadata, protected
            resource metadata and server `oauth` blocks; report non-https schemes. Loopback
            hosts (local development) are Low.""",
        limitations="Issuer mismatch between documents is not yet compared (planned).",
        impact="Token and authorization code interception.",
        remediation="Serve every OAuth endpoint and metadata document over HTTPS.",
        references=(SPEC_AUTH_SECURITY, "https://www.rfc-editor.org/rfc/rfc8414"),
        cwe_ids=(319,),
        transports=HTTP,
        modifiers=(
            mod("loopback", "endpoint is on a loopback address (local development)", Severity.LOW),
        ),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        owner = artifact.name if isinstance(artifact, ServerDefinition) else artifact.file
        file = artifact.file
        for label, url, ptr in _endpoints(artifact):
            parts = split(url)
            if parts is None or parts.scheme.lower() == "https":
                continue
            loop = bool(parts.hostname) and is_loopback(parts.hostname or "")
            yield _result(
                artifact,
                SourceLocation(file=file, pointer=ptr),
                owner,
                f"`{label}` is not HTTPS: {url}",
                url,
                ("loopback",) if loop else (),
            )


# --- MCP-AUTH-006 (P1) -------------------------------------------------------------
@register
class UnsafeGrantTypes(Rule):
    meta = meta(
        "MCP-AUTH-006",
        "Deprecated OAuth grant type offered",
        kind=Kind.FINDING,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.OAUTH_METADATA,),
        description="""Authorization server or client metadata lists the implicit or resource
            owner password grant. OAuth 2.1, which MCP authorization builds on, removes both.""",
        detection_logic="`grant_types_supported` / `grant_types` contains `implicit` or `password`.",
        limitations="Whether the grant is actually usable is not tested.",
        impact="Token leakage via URL fragments (implicit) or password handling by clients.",
        remediation="Disable the implicit and password grants; use authorization code with PKCE.",
        references=(SPEC_AUTH, "https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/"),
        cwe_ids=(1390,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if not isinstance(artifact, OAuthMetadata):
            return
        for key in ("grant_types_supported", "grant_types"):
            grants = artifact.data.get(key)
            if isinstance(grants, list):
                bad = sorted({g for g in grants if g in ("implicit", "password")})
                if bad:
                    yield _result(
                        artifact,
                        SourceLocation(file=artifact.path, pointer=f"/{key}"),
                        artifact.path,
                        f"{key} includes {', '.join(bad)}",
                        ", ".join(bad),
                    )


# --- MCP-AUTH-008 (P1) -------------------------------------------------------------
@register
class DcrOnly(Rule):
    meta = meta(
        "MCP-AUTH-008",
        "Authorization server relies on deprecated Dynamic Client Registration",
        kind=Kind.OBSERVATION,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        applies_to=(ArtifactKind.OAUTH_METADATA,),
        description="""Authorization server metadata offers Dynamic Client Registration but
            not Client ID Metadata Documents. DCR is deprecated as of MCP revision 2026-07-28
            in favour of CIMD.""",
        detection_logic="`registration_endpoint` present and `client_id_metadata_document_supported` not true.",
        limitations="Pre-registered clients are unaffected; this is a forward-compatibility note.",
        impact="Future clients may not be able to register.",
        remediation="Add Client ID Metadata Document support.",
        references=(SPEC_DEPRECATED, SPEC_AUTH),
        cwe_ids=(1104,),
    )

    def check(self, artifact: Artifact, ctx: RuleContext) -> Iterable[RawResult]:
        if (
            not isinstance(artifact, OAuthMetadata)
            or artifact.metadata_type != "authorization_server"
        ):
            return
        if (
            "registration_endpoint" in artifact.data
            and artifact.data.get("client_id_metadata_document_supported") is not True
        ):
            yield _result(
                artifact,
                SourceLocation(file=artifact.path, pointer="/registration_endpoint"),
                artifact.path,
                "only Dynamic Client Registration is offered",
                "registration_endpoint",
            )
