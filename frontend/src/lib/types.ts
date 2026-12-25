// Types mirroring the MCPAudit API (src/mcpaudit/core/models.py, persistence/store.py).

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Kind = "finding" | "indicator" | "observation";
export type Confidence = "high" | "medium" | "low";
export type CheckStatus = "passed" | "failed" | "skipped" | "not_applicable" | "error";

export interface SourceLocation {
  file: string;
  pointer: string;
  line: number | null;
  column: number | null;
}

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  kind: Kind;
  severity: Severity;
  severity_rationale: string[];
  confidence: Confidence;
  evidence: { summary: string; snippet: string | null; matched: string | null; context: Record<string, string> };
  location: SourceLocation;
  affected: { type: string; name: string };
  impact: string;
  remediation: string;
  references: string[];
  cwe: string[];
  detected_at: string;
  suppressed: { justification: string; expires: string | null } | null;
}

export interface CheckResult {
  rule_id: string;
  target: string;
  status: CheckStatus;
  reason: string | null;
}

export interface Diagnostic {
  code: string;
  file: string | null;
  message: string;
}

export type SeverityCounts = Record<Severity, number>;

export interface ScanResult {
  schema_version: string;
  scan_id: string;
  project_id: string;
  started_at: string;
  finished_at: string;
  scanner_version: string;
  ruleset_version: string;
  mode: string;
  rules_executed: string[];
  checks: CheckResult[];
  diagnostics: Diagnostic[];
  findings: Finding[];
  summary: {
    scoring_version: string;
    counts: SeverityCounts;
    counts_by_kind: Record<Kind, number>;
    suppressed: number;
    points: number;
    risk_score: number;
    risk_rating: Severity | "none";
  };
  inventory: {
    files_examined: number;
    files_parsed: number;
    servers: { name: string; transport: string; client_format: string; location: SourceLocation }[];
    tool_catalogs: number;
    tools: number;
    dependency_manifests: number;
    oauth_documents: number;
    unrecognised_files: string[];
    unrecognised_count: number;
  };
  vulndb: { available: boolean; source: string | null; snapshot_at: string | null; stale: boolean } | null;
  limitations: string[];
  compared_with: string | null;
}

export interface ScanSummary {
  scan_id: string;
  project_id: string;
  source: string;
  started_at: string;
  finished_at: string;
  risk_score: number;
  risk_rating: Severity | "none";
  counts: SeverityCounts;
  suppressed: number;
  checks_skipped: number;
  checks_error: number;
  files_parsed: number;
  compared_with: string | null;
}

export interface ScanList {
  total: number;
  limit: number;
  offset: number;
  scans: ScanSummary[];
}

export interface ScanCreated {
  scan: ScanSummary;
  gate: { fail_on: Severity | null; passed: boolean; failing_results: number };
  unsupported_files: string[];
}

export interface FindingRef {
  finding_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  kind: Kind;
  confidence: Confidence;
  affected: string;
  location: string;
}

export interface Comparison {
  base: string;
  head: string;
  new: FindingRef[];
  resolved: FindingRef[];
  unchanged: FindingRef[];
}

export interface Overview {
  total_scans: number;
  total_projects: number;
  findings_all_scans: number;
  latest_per_project: ScanSummary[];
  open_findings_latest: SeverityCounts;
  recent: ScanSummary[];
  trend: { scan_id: string; project_id: string; finished_at: string; risk_score: number; risk_rating: string }[];
}

export interface Rule {
  id: string;
  title: string;
  category: string;
  kind: Kind;
  default_severity: Severity;
  default_confidence: Confidence;
  applies_to: string[];
  transports: string[] | null;
  description: string;
  detection_logic: string;
  limitations: string;
  impact: string;
  remediation: string;
  severity_modifiers: { id: string; severity: Severity; description: string }[];
  references: string[];
  cwe: string[];
  version: number;
}

export interface StoreSettings {
  retention_days: number | null;
  ai_enabled: boolean;
  ai_include_evidence: boolean;
  ai_model: string;
  ai_effort: "low" | "medium" | "high" | "xhigh" | "max";
}

export interface Explanation {
  kind: "finding" | "summary";
  finding_id: string | null;
  requested_model: string;
  model: string;
  include_evidence: boolean;
  served_by_fallback: boolean;
  created_at: string;
  text: string;
}

export interface SettingsView {
  settings: StoreSettings;
  scan_roots: string[];
  vulndb: { available: boolean; source: string; snapshot_at: string | null; stale: boolean };
  limits: { max_upload_files: number; max_file_bytes: number; max_concurrent_scans: number };
  ai: { sdk_installed: boolean; api_key_env_set: boolean; note: string };
  version: string;
}

export interface FindingIndexEntry {
  scan_id: string;
  project_id: string;
  finished_at: string;
  finding_id: string;
  rule_id: string;
  category: string;
  kind: Kind;
  severity: Severity;
  confidence: Confidence;
  title: string;
  affected_type: string;
  affected_name: string;
  file: string;
  line: number | null;
  suppressed: boolean;
}

export interface FindingIndexPage {
  total: number;
  limit: number;
  offset: number;
  scope: "latest" | "all" | "scan";
  findings: FindingIndexEntry[];
}

export interface FindingFilters {
  scope?: "latest" | "all";
  severity?: string[];
  kind?: string[];
  confidence?: string[];
  category?: string[];
  rule_id?: string;
  project_id?: string;
  scan_id?: string;
  include_suppressed?: boolean;
  sort?: "severity" | "newest" | "rule";
  limit?: number;
  offset?: number;
}
