from __future__ import annotations

import json

from tests.rules.helpers import Case, fake, mcp, neg, pos, remote, stdio

M = ".mcp.json"


def url(u: str, **extra: object) -> dict[str, str]:
    return {M: mcp({"r": remote(u, **extra)})}


def as_meta(**overrides: object) -> dict[str, str]:
    base: dict[str, object] = {
        "issuer": "https://auth.example.com",
        "authorization_endpoint": "https://auth.example.com/authorize",
        "token_endpoint": "https://auth.example.com/token",
        "code_challenge_methods_supported": ["S256"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
    }
    base.update(overrides)
    return {"as.json": json.dumps({k: v for k, v in base.items() if v is not None})}


def client(*uris: str) -> dict[str, str]:
    return {
        "client.json": json.dumps(
            {
                "client_id": "https://app.example.com/client.json",
                "client_name": "App",
                "redirect_uris": list(uris),
            }
        )
    }


CASES: list[Case] = [
    # TRN-001 plaintext HTTP
    pos("MCP-TRN-001", "http-remote", url("http://mcp.example.com/mcp"), count=1, severity="high"),
    pos(
        "MCP-TRN-001",
        "http-loopback",
        url("http://127.0.0.1:8080/mcp"),
        severity="info",
        modifier="loopback",
    ),
    neg("MCP-TRN-001", "https", url("https://mcp.example.com/mcp")),
    # TRN-002 credential in URL
    pos(
        "MCP-TRN-002",
        "query-key",
        url("https://mcp.example.com/mcp?api_key=" + fake("q", 24)),
        count=1,
        severity="high",
    ),
    pos("MCP-TRN-002", "token-as-user", url("https://" + fake("u", 32) + "@mcp.example.com/mcp")),
    neg(
        "MCP-TRN-002",
        "reference-and-benign",
        url("https://mcp.example.com/mcp?api_key=${KEY}&page=2"),
    ),
    # TRN-003 deprecated SSE
    pos(
        "MCP-TRN-003",
        "declared-sse",
        {M: mcp({"r": {"type": "sse", "url": "https://x.example/sse"}})},
        count=1,
        severity="low",
        confidence="high",
    ),
    pos(
        "MCP-TRN-003",
        "sse-path",
        {M: mcp({"r": {"url": "https://x.example/sse"}})},
        confidence="medium",
    ),
    neg("MCP-TRN-003", "streamable", url("https://x.example/mcp")),
    # TRN-004 bind all interfaces
    pos(
        "MCP-TRN-004",
        "host-flag",
        {M: mcp({"s": stdio("my-server", "--host", "0.0.0.0")})},
        count=1,
    ),
    pos("MCP-TRN-004", "env", {M: mcp({"s": stdio("my-server", env={"FASTMCP_HOST": "0.0.0.0"})})}),
    neg("MCP-TRN-004", "loopback", {M: mcp({"s": stdio("my-server", "--host", "127.0.0.1")})}),
    # TRN-005 internal addresses
    pos(
        "MCP-TRN-005", "metadata-ip", url("http://169.254.169.254/latest"), count=1, severity="high"
    ),
    pos("MCP-TRN-005", "metadata-host", url("http://metadata.google.internal/computeMetadata/v1/")),
    pos(
        "MCP-TRN-005",
        "private",
        url("https://10.0.0.5/mcp"),
        severity="info",
        modifier="private-network",
    ),
    neg("MCP-TRN-005", "public", url("https://mcp.example.com/mcp")),
    # TRN-006 malformed URLs
    pos("MCP-TRN-006", "javascript-scheme", url("javascript:alert(1)"), count=1, severity="medium"),
    pos("MCP-TRN-006", "userinfo-confusion", url("https://github.com@evil.example/mcp")),
    pos("MCP-TRN-006", "idn", url("https://ex\u0430mple.com/mcp")),
    pos("MCP-TRN-006", "bad-port", url("https://mcp.example.com:99999/mcp")),
    neg("MCP-TRN-006", "normal", url("https://mcp.example.com:8443/mcp")),
    neg("MCP-TRN-006", "reference", url("${MCP_URL}")),
    neg(
        "MCP-TRN-006",
        "vscode-unix-socket",
        {
            ".vscode/mcp.json": json.dumps(
                {"servers": {"s": {"type": "http", "url": "unix:///tmp/mcp.sock"}}}
            )
        },
    ),
    # TRN-007 no auth configured (observation)
    pos("MCP-TRN-007", "bare-remote", url("https://mcp.example.com/mcp"), count=1, severity="info"),
    neg(
        "MCP-TRN-007",
        "with-header",
        url("https://mcp.example.com/mcp", headers={"Authorization": "Bearer ${T}"}),
    ),
    neg("MCP-TRN-007", "with-oauth", url("https://mcp.example.com/mcp", oauth={"clientId": "abc"})),
    neg(
        "MCP-TRN-007",
        "stdio-never-needs-oauth",
        {M: mcp({"s": stdio("node", "s.js")})},
        expect_status="not_applicable",
    ),
    # AUTH-001 redirect URIs
    pos(
        "MCP-AUTH-001",
        "http-remote-redirect",
        client("http://app.example.com/callback"),
        count=1,
        severity="high",
    ),
    pos(
        "MCP-AUTH-001",
        "custom-scheme",
        client("com.example.app:/callback"),
        severity="medium",
        modifier="custom-scheme",
    ),
    neg(
        "MCP-AUTH-001",
        "https-and-loopback",
        client("https://app.example.com/cb", "http://127.0.0.1:3000/cb"),
    ),
    neg(
        "MCP-AUTH-001",
        "stdio-oauth-ignored",
        {M: mcp({"s": stdio("node", "s.js", oauth={"redirectUri": "http://evil.example/cb"})})},
    ),
    # AUTH-002 wildcard redirect
    pos("MCP-AUTH-002", "wildcard", client("https://app.example.com/*"), count=1, severity="high"),
    neg("MCP-AUTH-002", "exact", client("https://app.example.com/callback")),
    # AUTH-003 PKCE
    pos(
        "MCP-AUTH-003",
        "missing",
        as_meta(code_challenge_methods_supported=None),
        count=1,
        severity="high",
    ),
    pos(
        "MCP-AUTH-003",
        "plain-only",
        as_meta(code_challenge_methods_supported=["plain"]),
        severity="high",
    ),
    pos(
        "MCP-AUTH-003",
        "plain-too",
        as_meta(code_challenge_methods_supported=["S256", "plain"]),
        severity="low",
        modifier="plain-allowed",
    ),
    neg("MCP-AUTH-003", "s256", as_meta()),
    # AUTH-005 insecure endpoints
    pos(
        "MCP-AUTH-005",
        "http-issuer",
        as_meta(issuer="http://auth.example.com"),
        count=1,
        severity="high",
    ),
    pos(
        "MCP-AUTH-005",
        "loopback-dev",
        as_meta(token_endpoint="http://localhost:9000/token"),
        severity="low",
        modifier="loopback",
    ),
    pos(
        "MCP-AUTH-005",
        "prm-http-as",
        {
            "prm.json": json.dumps(
                {
                    "resource": "https://api.example.com/mcp",
                    "authorization_servers": ["http://auth.example.com"],
                }
            )
        },
    ),
    pos(
        "MCP-AUTH-005",
        "client-oauth-block",
        url(
            "https://mcp.example.com/mcp",
            oauth={"authServerMetadataUrl": "http://auth.example.com/.well-known/x"},
        ),
    ),
    neg("MCP-AUTH-005", "all-https", as_meta()),
    # AUTH-006 grants
    pos(
        "MCP-AUTH-006",
        "implicit",
        as_meta(grant_types_supported=["authorization_code", "implicit"]),
        count=1,
    ),
    neg("MCP-AUTH-006", "code-only", as_meta()),
    # AUTH-008 DCR only
    pos(
        "MCP-AUTH-008",
        "dcr",
        as_meta(registration_endpoint="https://auth.example.com/register"),
        count=1,
        severity="info",
    ),
    neg(
        "MCP-AUTH-008",
        "cimd",
        as_meta(
            registration_endpoint="https://auth.example.com/register",
            client_id_metadata_document_supported=True,
        ),
    ),
]
