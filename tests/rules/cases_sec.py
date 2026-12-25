from __future__ import annotations

import json

from tests.rules.helpers import (
    Case,
    aws_key_id,
    fake,
    gh_token,
    jwt,
    mcp,
    neg,
    pem,
    pos,
    remote,
    stdio,
    stripe_test,
)

M = ".mcp.json"


def env(**values: str) -> dict[str, str]:
    return {M: mcp({"s": stdio("node", "s.js", env=values)})}


CASES: list[Case] = [
    # SEC-001 private keys
    pos("MCP-SEC-001", "rsa-in-env", env(SSH_KEY=pem()), count=1, severity="critical"),
    pos(
        "MCP-SEC-001",
        "encrypted",
        env(KEY=pem(encrypted=True)),
        severity="high",
        modifier="encrypted",
    ),
    pos("MCP-SEC-001", "pem-in-text", {"requirements.txt": "mcp==1.0\n# " + pem()}),
    neg("MCP-SEC-001", "header-only", env(KEY="-----BEGIN PRIVATE KEY----- paste here")),
    # SEC-002 cloud credentials
    pos(
        "MCP-SEC-002",
        "aws-key-id",
        env(AWS_ACCESS_KEY_ID=aws_key_id()),
        count=1,
        severity="critical",
    ),
    pos(
        "MCP-SEC-002",
        "aws-secret",
        env(
            AWS_SECRET_ACCESS_KEY=fake(
                "awss", 40, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+"
            )
        ),
        count=1,
    ),
    pos(
        "MCP-SEC-002",
        "aws-doc-example",
        env(AWS_ACCESS_KEY_ID="AKIA" + "IOSFODNN7EXAMPLE"),
        severity="info",
        modifier="documentation-example",
    ),
    pos(
        "MCP-SEC-002",
        "gcp-service-account",
        {
            "sa.json": json.dumps(
                {"type": "service_account", "project_id": "p", "private_key": pem()}
            )
        },
    ),
    neg("MCP-SEC-002", "short-prefix", env(KEY_ID="AKIA1234")),
    # SEC-003 known token formats
    pos("MCP-SEC-003", "github", env(GITHUB_TOKEN=gh_token()), count=1, severity="high"),
    pos(
        "MCP-SEC-003",
        "stripe-test",
        env(STRIPE_KEY=stripe_test()),
        severity="low",
        modifier="test-mode",
    ),
    pos("MCP-SEC-003", "inside-args", {M: mcp({"s": stdio("srv", "--token=" + gh_token("arg"))})}),
    neg("MCP-SEC-003", "placeholder", env(GITHUB_TOKEN="ghp_" + "x" * 36)),
    neg("MCP-SEC-003", "reference", env(GITHUB_TOKEN="${GITHUB_TOKEN}")),
    neg(
        "MCP-SEC-003",
        "your-key",
        env(ANTHROPIC_API_KEY="sk-ant-" + "your-api-key-goes-right-here-ok"),
    ),
    # SEC-004 URL / connection string credentials
    pos(
        "MCP-SEC-004",
        "postgres-url",
        env(DATABASE_URL="postgres://admin:" + fake("pw", 14) + "@db:5432/app"),
        count=1,
        severity="high",
    ),
    pos(
        "MCP-SEC-004",
        "ado-string",
        env(CONN="Server=db;User Id=sa;Password=" + fake("ado", 12) + ";"),
    ),
    neg(
        "MCP-SEC-004",
        "reference-password",
        env(DATABASE_URL="postgres://admin:${DB_PASSWORD}@db:5432/app"),
    ),
    neg("MCP-SEC-004", "no-password", env(DATABASE_URL="postgres://admin@db:5432/app")),
    # SEC-005 generic literal secrets
    pos(
        "MCP-SEC-005",
        "custom-secret",
        env(MY_SERVICE_SECRET=fake("gen", 20)),
        count=1,
        severity="medium",
    ),
    pos(
        "MCP-SEC-005",
        "long-high-entropy",
        env(INTERNAL_API_KEY=fake("gen2", 40)),
        confidence="high",
    ),
    neg(
        "MCP-SEC-005",
        "references-and-non-secrets",
        env(
            API_KEY="${API_KEY}",
            TOKEN_URL="https://auth.example.com/token",
            PASSWORD_FILE="/run/secrets/db",
            AUTH_MODE="oauth-device-flow",
            SECRET_NAME="prod-db-creds",
        ),
    ),
    neg("MCP-SEC-005", "known-format-left-to-sec003", env(GH_TOKEN=gh_token("g2"))),
    # Regression: module paths / host names under keys containing "auth" (an
    # .import_linter_cache file once produced seven false positives).
    neg(
        "MCP-SEC-005",
        "dotted-identifiers-are-not-secrets",
        env(
            AUTH_MODULE_IMPORTS="mcpaudit.rules.auth",
            SECRET_STORE_HOST="vault.internal.example.com",
            TOKEN_CLIENT="my_pkg.sub-module.client",
        ),
    ),
    pos(
        "MCP-SEC-005",
        "dotted-secret-with-mixed-case-still-reported",
        env(SERVICE_SECRET=f"{fake('dot1', 14)}.{fake('dot2', 14)}"),
        count=1,
    ),
    neg("MCP-SEC-005", "low-entropy", env(DB_PASSWORD="aaaabbbbaaaabbbb")),
    # SEC-006 header credentials
    pos(
        "MCP-SEC-006",
        "bearer-literal",
        {
            M: mcp(
                {
                    "r": remote(
                        "https://mcp.example.com/mcp",
                        headers={"Authorization": "Bearer " + fake("hdr", 32)},
                    )
                }
            )
        },
        count=1,
        severity="high",
    ),
    pos(
        "MCP-SEC-006",
        "api-key-header",
        {
            M: mcp(
                {
                    "r": remote(
                        "https://mcp.example.com/mcp", headers={"X-API-Key": fake("hdr2", 24)}
                    )
                }
            )
        },
    ),
    neg(
        "MCP-SEC-006",
        "references",
        {
            M: mcp(
                {
                    "r": remote(
                        "https://mcp.example.com/mcp",
                        headers={"Authorization": "Bearer ${TOKEN}", "X-API-Key": "${input:key}"},
                    )
                }
            )
        },
    ),
    neg(
        "MCP-SEC-006",
        "non-secret-header",
        {
            M: mcp(
                {"r": remote("https://mcp.example.com/mcp", headers={"Accept": "application/json"})}
            )
        },
    ),
    # SEC-007 JWT
    pos("MCP-SEC-007", "jwt", env(SESSION=jwt()), count=1, severity="medium"),
    neg(
        "MCP-SEC-007",
        "not-json-header",
        env(SESSION="eyJ" + fake("j", 20) + ".eyJ" + fake("k", 20) + "." + fake("l", 20)),
    ),
]
