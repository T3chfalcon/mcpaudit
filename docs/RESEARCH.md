# MCPAudit — Phase 1 Research Notes

Status: Phase 1 baseline, written 2026-12-24.
Purpose: record the protocol facts and ecosystem conventions that MCPAudit's
rules depend on, with a source for each, so that rule logic can be checked
against them and updated when the protocol changes.

Facts marked **[verified 2026-12-24]** were read from the official
specification pages on that date. Facts marked **[unverified]** come from
the authors' prior knowledge of client documentation and must be checked
against current client docs before the rule that depends on them ships
(tracked in Phase 3).

---

## 1. Protocol revisions

| Revision | Notes |
|---|---|
| 2026-07-28 | Current stable revision **[verified 2026-12-24]**. Source: https://modelcontextprotocol.io/specification/versioning |
| 2025-11-25 | Previous revision. Uses the `initialize` handshake. |
| 2025-06-18, 2025-03-26, 2024-11-05 | Earlier revisions still found in deployed servers. |

Implications for MCPAudit:

* Rules must not assume a single revision. Each rule that depends on
  revision-specific behaviour records which revisions it applies to.
* The versioning page describes revisions up to 2025-11-25 as
  "handshake-based". The live-metadata client (Phase 5+) must therefore
  support both the legacy `initialize` handshake and whatever discovery the
  2026-07-28 revision uses. **Open item R-1:** read the 2026-07-28
  lifecycle and Streamable HTTP binding pages before implementing the live
  client.

## 2. Transports

* Standard transports in 2026-07-28: **stdio** and **Streamable HTTP**
  **[verified]**. Source:
  https://modelcontextprotocol.io/specification/2026-07-28/basic/transports.md
* **HTTP+SSE** transport: deprecated since 2025-03-26, migration target
  Streamable HTTP **[verified]**. Source:
  https://modelcontextprotocol.io/specification/2026-07-28/deprecated.md
* Other features deprecated in 2026-07-28 **[verified]**: Roots, Sampling,
  Logging, Dynamic Client Registration (DCR). Earliest removal: first
  revision on or after 2027-07-28.
* **Open item R-2:** the Origin-header validation / DNS-rebinding /
  loopback-binding requirements for Streamable HTTP servers live on the
  Streamable HTTP binding page, which was not read in Phase 1. Rule
  `MCP-TRN-004` cites the security best-practices page until then.

## 3. Authorization

Source pages **[verified]**:
https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization.md,
.../authorization/client-registration.md,
.../authorization/security-considerations.md

* Authorization is **optional**. HTTP transports SHOULD conform.
  **STDIO implementations SHOULD NOT follow the authorization spec** and
  should take credentials from the environment. MCPAudit must therefore
  never require OAuth for stdio servers.
* Servers MUST implement OAuth 2.0 Protected Resource Metadata (RFC 9728).
  Clients MUST use it for authorization-server discovery.
* Clients MUST implement Resource Indicators (RFC 8707) and send the
  `resource` parameter in authorization and token requests.
* Servers MUST validate that access tokens were issued for them (audience),
  and MUST NOT accept tokens not explicitly issued for the server (no token
  passthrough).
* PKCE: clients MUST implement PKCE and MUST use S256 when technically
  capable. **If `code_challenge_methods_supported` is absent from
  authorization-server metadata, clients MUST refuse to proceed.**
* Redirect URIs MUST be localhost or HTTPS. Authorization-server endpoints
  MUST be HTTPS. Authorization servers MUST match redirect URIs exactly.
* Client registration order: pre-registration → Client ID Metadata
  Documents (CIMD, preferred) → DCR (deprecated in 2026-07-28) → prompt user.

## 4. Named attack categories (security best practices)

Source **[verified]**:
https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices.md

Confused deputy · Token passthrough · SSRF · State handle hijacking ·
Local MCP server compromise · OAuth authorization URL validation
(JavaScript-URL / command injection) · stdio transport security in proxy
scenarios · Mix-up attacks · Localhost redirect URI impersonation ·
Scope minimisation.

## 5. Ecosystem attack classes (outside the spec)

* **Tool poisoning:** malicious instructions in tool descriptions that the
  model reads but the user does not see (Invariant Labs, 2025).
* **Rug pull:** a server changes tool definitions after the user approved it.
  Detectable only by comparing definitions across scans (baseline hashes).
* **Tool shadowing / cross-server manipulation:** one server's description
  changes how the model uses another server's tools.
* **"Lethal trifecta":** one agent with access to private data, exposure to
  untrusted content, and an external communication channel (S. Willison,
  2025). Drives the capability-combination rule.
* **Hidden Unicode:** Unicode tag characters (U+E0000–U+E007F), zero-width
  and bidi control characters hiding text from human reviewers.
* **Supply chain:** `npx -y <pkg>` / `uvx <pkg>` with no version run the
  newest published version on every launch; typosquatting of popular
  server packages.

## 6. Client configuration formats

Format is detected by structure, not by filename alone. Verification status
as of 2026-12-24: **[verified]** rows were read from the client's official
docs; **[unverified]** rows could not be checked because the documentation
URLs now redirect to other domains, which were not followed.

| Client | Typical path | Shape | Status |
|---|---|---|---|
| Claude Desktop | `claude_desktop_config.json` | `{"mcpServers": {name: {command, args, env}}}` | unverified (stable, widely documented) |
| Claude Code | `.mcp.json` (project), `~/.claude.json` (user; per-project under `projects.<path>.mcpServers`) | `type` = `stdio`/`http` (alias `streamable-http`)/`sse` (deprecated)/`ws`; `command`, `args`, `env`; `url`, `headers`, `headersHelper` (a command that prints headers); `oauth` {`clientId`, `callbackPort`, `authServerMetadataUrl`, `scopes`}; `${VAR}` / `${VAR:-default}`. A `url` without `type` is read as stdio and rejected by the client. Approval settings live in settings files: `enableAllProjectMcpServers`, `enabledMcpjsonServers`, `disabledMcpjsonServers` | verified (code.claude.com/docs/en/mcp, settings-reference) |
| VS Code | `.vscode/mcp.json` (editor-managed, now described as the deprecated local format); Copilot: `.mcp.json` / `~/.copilot/mcp-config.json` with `mcpServers` | `servers` + `inputs`; `type` = `stdio`/`http`/`sse`; `command`, `args`, `cwd`, `env`, `envFile`; `url` (also `unix://`, `pipe://`), `headers`, `oauth.clientId`; `${input:id}`, `${workspaceFolder}`. Comments: not documented (accepted anyway, D-17) | verified (code.visualstudio.com MCP pages) |
| Cursor | `.cursor/mcp.json`, `~/.cursor/mcp.json` | `mcpServers` with `command`/`args`/`env` or `url`/`headers` | unverified (docs redirect off-site) |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | `mcpServers`, remote via `serverUrl` | unverified (docs redirect off-site) |
| OpenAI Codex CLI | `~/.codex/config.toml` | `[mcp_servers.<name>]` with `command`, `args`, `env` | unverified (docs redirect off-site) |
| Cline / Roo | `cline_mcp_settings.json` | `mcpServers`; `command`/`args`/`env`; `type` = `streamableHttp`/`sse` with `url`, `headers` (**default `sse` when `type` is omitted**); `autoApprove` list, `disabled`. `alwaysAllow` (older Cline/Roo) is not in current docs but still recognised | verified (docs.cline.bot) |
| MCP Registry | `server.json` | `packages[]` (`registryType`, `identifier`, `version`, `transport`), `remotes[]` | unverified |

Metadata documents (from users or live discovery):

* `tools/list` result: `tools[]` with `name`, `title`, `description`,
  `inputSchema`, `outputSchema`, `annotations` (`readOnlyHint`,
  `destructiveHint`, `idempotentHint`, `openWorldHint`). The spec treats
  annotations as **untrusted hints**, so rules may use them only as signals,
  never as proof of safety.
* `resources/list`, `resources/templates/list`, `prompts/list`, and server
  `instructions` text.

## 7. Vulnerability data

* **OSV** (https://osv.dev, schema https://ossf.github.io/osv-schema/) covers
  npm and PyPI and publishes per-ecosystem bulk exports. That lets MCPAudit
  match versions **offline**, so scans do not send package names to a
  third party.
* Severity in OSV records: CVSS vectors in `severity[]` and/or
  `database_specific.severity` (GHSA: LOW/MODERATE/HIGH/CRITICAL).
* OSV exports are not signed. Integrity relies on HTTPS. Accepted residual
  risk, see THREAT_MODEL.md T-12.

## 8. Environment facts found in Phase 1

* Host Python is **3.10.12**. The project requires **3.12+**. Phase 2 needs
  a 3.12 interpreter (see DECISIONS.md D-01).
* Node 22.x, npm 10.x, Docker 29.x and git 2.34 are available.
