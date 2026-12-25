// Synthetic API responses for tests. Not real scan data.
import { vi } from "vitest";

import type { Finding, FindingIndexEntry, FindingIndexPage, Overview, Rule, ScanResult, ScanSummary, SettingsView } from "../lib/types";

export const XSS = '<img src=x onerror="alert(1)">';

export function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: "MCPA-0000000000000001",
    rule_id: "MCP-CFG-003",
    title: "Privilege escalation at server launch",
    description: "The server is started through sudo.",
    kind: "finding",
    severity: "high",
    severity_rationale: ["default severity high (MCP-CFG-003)"],
    confidence: "high",
    evidence: { summary: "server is launched with `sudo`", snippet: "sudo node s.js", matched: "sudo", context: {} },
    location: { file: ".mcp.json", pointer: "/mcpServers/s/command", line: 3, column: 5 },
    affected: { type: "server", name: "s" },
    impact: "Server compromise becomes system compromise.",
    remediation: "Run MCP servers as an unprivileged user.",
    references: ["https://cwe.mitre.org/data/definitions/250.html"],
    cwe: ["CWE-250"],
    detected_at: "2026-12-01T12:00:00Z",
    suppressed: null,
    ...over,
  };
}

export function scanResult(over: Partial<ScanResult> = {}): ScanResult {
  return {
    schema_version: "1.0.0",
    scan_id: "scan-1",
    project_id: "demo",
    started_at: "2026-12-01T12:00:00Z",
    finished_at: "2026-12-01T12:00:01Z",
    scanner_version: "0.1.0.dev0",
    ruleset_version: "rules-abc",
    mode: "static",
    rules_executed: ["MCP-CFG-003", "MCP-DEP-001"],
    checks: [
      { rule_id: "MCP-CFG-003", target: "server:s", status: "failed", reason: null },
      { rule_id: "MCP-DEP-001", target: "server:s", status: "skipped", reason: "vulnerability database not installed" },
    ],
    diagnostics: [{ code: "parse.invalid_json", file: "bad.json", message: "expected ':' at line 1, column 9" }],
    findings: [
      finding(),
      finding({ id: "MCPA-0000000000000002", rule_id: "MCP-INJ-001", kind: "indicator", severity: "medium", title: "Instruction-override language" }),
    ],
    summary: {
      scoring_version: "score-v1",
      counts: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
      counts_by_kind: { finding: 1, indicator: 1, observation: 0 },
      suppressed: 0,
      points: 7.2,
      risk_score: 25,
      risk_rating: "high",
    },
    inventory: {
      files_examined: 2,
      files_parsed: 1,
      servers: [{ name: "s", transport: "stdio", client_format: "mcp_json", location: { file: ".mcp.json", pointer: "/mcpServers/s", line: 2, column: 5 } }],
      tool_catalogs: 0,
      tools: 0,
      dependency_manifests: 0,
      oauth_documents: 0,
      unrecognised_files: ["tsconfig.json"],
      unrecognised_count: 1,
    },
    vulndb: { available: false, source: null, snapshot_at: null, stale: false },
    limitations: ["Static analysis examines configuration and metadata only."],
    compared_with: null,
    ...over,
  };
}

export function summary(over: Partial<ScanSummary> = {}): ScanSummary {
  return {
    scan_id: "scan-1",
    project_id: "demo",
    source: "api-upload",
    started_at: "2026-12-01T12:00:00Z",
    finished_at: "2026-12-01T12:00:01Z",
    risk_score: 25,
    risk_rating: "high",
    counts: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
    suppressed: 0,
    checks_skipped: 1,
    checks_error: 0,
    files_parsed: 1,
    compared_with: null,
    ...over,
  };
}

export const emptyOverview: Overview = {
  total_scans: 0,
  total_projects: 0,
  findings_all_scans: 0,
  latest_per_project: [],
  open_findings_latest: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  recent: [],
  trend: [],
};

export const settingsView: SettingsView = {
  settings: { retention_days: 90, ai_enabled: false, ai_include_evidence: false, ai_model: "claude-opus-5-5", ai_effort: "medium" },
  scan_roots: [],
  vulndb: { available: false, source: "unavailable", snapshot_at: null, stale: true },
  limits: { max_upload_files: 20, max_file_bytes: 5 * 1024 * 1024, max_concurrent_scans: 2 },
  ai: { sdk_installed: true, api_key_env_set: false, note: "" },
  version: "0.1.0.dev0",
};

export function rule(over: Partial<Rule> = {}): Rule {
  return {
    id: "MCP-CFG-003",
    title: "Privilege escalation at server launch",
    category: "CFG",
    kind: "finding",
    default_severity: "high",
    default_confidence: "high",
    applies_to: ["server"],
    transports: null,
    description: "d",
    detection_logic: "argv0 is sudo",
    limitations: "Escalation inside the binary is not visible.",
    impact: "i",
    remediation: "r",
    severity_modifiers: [],
    references: ["https://example.com/ref", "javascript:alert(1)"],
    cwe: ["CWE-250"],
    version: 1,
    ...over,
  };
}

export function indexEntry(over: Partial<FindingIndexEntry> = {}): FindingIndexEntry {
  return {
    scan_id: "scan-1",
    project_id: "demo",
    finished_at: "2026-12-01T12:00:01Z",
    finding_id: "MCPA-0000000000000001",
    rule_id: "MCP-CFG-003",
    category: "CFG",
    kind: "finding",
    severity: "high",
    confidence: "high",
    title: "Privilege escalation at server launch",
    affected_type: "server",
    affected_name: "s",
    file: ".mcp.json",
    line: 3,
    suppressed: false,
    ...over,
  };
}

export function indexPage(findings: FindingIndexEntry[], over: Partial<FindingIndexPage> = {}): FindingIndexPage {
  return { total: findings.length, limit: 50, offset: 0, scope: "latest", findings, ...over };
}

type Handler = (url: string, init: RequestInit) => unknown;

/** Install a fetch mock routing by "METHOD /path" prefix. Returns the mock for assertions. */
export function mockApi(routes: Record<string, Handler | unknown>) {
  const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    const method = (init.method ?? "GET").toUpperCase();
    const path = url.replace(/^\/api\/v1/, "").split("?")[0] ?? "";
    const key = Object.keys(routes)
      .filter((k) => {
        const [m, p] = k.split(" ");
        return m === method && p !== undefined && (path === p || path.startsWith(`${p}/`) || (p.endsWith("*") && path.startsWith(p.slice(0, -1))));
      })
      .sort((a, b) => b.length - a.length)[0];
    if (!key) return new Response(JSON.stringify({ detail: "not found" }), { status: 404 });
    const route = routes[key];
    const body = typeof route === "function" ? (route as Handler)(url, init) : route;
    if (body instanceof Response) return body;
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}
