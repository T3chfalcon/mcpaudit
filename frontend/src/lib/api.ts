// Minimal API client. Same-origin only; state-changing requests carry the CSRF
// header the server requires; an optional bearer token lives in sessionStorage
// (cleared when the tab closes, never in localStorage).

import type {
  Comparison,
  Overview,
  Rule,
  ScanCreated,
  ScanList,
  ScanResult,
  SettingsView,
  StoreSettings,
  Explanation,
  Finding,
  FindingFilters,
  FindingIndexPage,
} from "./types";

const TOKEN_KEY = "mcpaudit.token";
export const API = "/api/v1";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

type Listener = () => void;
const unauthorizedListeners = new Set<Listener>();

export function onUnauthorized(listener: Listener): () => void {
  unauthorizedListeners.add(listener);
  return () => unauthorizedListeners.delete(listener);
}

export function getToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable: token lasts for this page only */
  }
}

function detailText(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((d) => (d && typeof d === "object" && "msg" in d ? String((d as { msg: unknown }).msg) : String(d)))
      .join("; ");
  }
  return "request failed";
}

export async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (method !== "GET" && method !== "HEAD") headers.set("X-MCPAudit-Request", "1");
  const response = await fetch(`${API}${path}`, {
    ...init,
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
  });
  if (response.status === 401) unauthorizedListeners.forEach((l) => l());
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    try {
      const body = (await response.json()) as { detail?: unknown };
      if (body.detail !== undefined) message = detailText(body.detail);
    } catch {
      /* non-JSON error */
    }
    throw new ApiError(response.status, message);
  }
  return response;
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  return (await (await request(path, init)).json()) as T;
}

type QueryValue = string | number | boolean | undefined | null | string[];

function query(params: Record<string, QueryValue>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (Array.isArray(v)) v.forEach((item) => q.append(k, item));
    else if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

export const api = {
  health: () => json<{ status: string }>("/health"),
  version: () => json<{ mcpaudit: string; rules: number }>("/version"),
  overview: () => json<Overview>("/stats/overview"),
  scans: (p: { project_id?: string; limit?: number; offset?: number } = {}) =>
    json<ScanList>(`/scans${query(p)}`),
  scan: (id: string) => json<ScanResult>(`/scans/${encodeURIComponent(id)}`),
  finding: (scanId: string, findingId: string) =>
    json<{ finding: Finding; rule: Rule | null }>(
      `/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}`,
    ),
  findings: (f: FindingFilters = {}) => json<FindingIndexPage>(`/findings${query({ ...f })}`),
  deleteScan: (id: string) => request(`/scans/${encodeURIComponent(id)}`, { method: "DELETE" }),
  compare: (base: string, head: string) => json<Comparison>(`/compare${query({ base, head })}`),
  rules: () => json<Rule[]>("/rules"),
  rule: (id: string) => json<Rule>(`/rules/${encodeURIComponent(id)}`),
  settings: () => json<SettingsView>("/settings"),
  explain: (scanId: string, findingId: string | null) =>
    json<Explanation>(`/scans/${encodeURIComponent(scanId)}/explain`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ finding_id: findingId }),
    }),
  explanations: (scanId: string, findingId?: string) =>
    json<Explanation[]>(`/scans/${encodeURIComponent(scanId)}/explanations${query({ finding_id: findingId })}`),
  updateSettings: (changes: Partial<StoreSettings>) =>
    json<SettingsView>("/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(changes),
    }),
  purge: () => json<{ removed: number }>("/maintenance/purge", { method: "POST" }),
  upload: (form: FormData) => json<ScanCreated>("/scans", { method: "POST", body: form }),
  scanDirectory: (body: {
    root: string;
    path: string;
    project_id?: string;
    categories: string[];
    client_format?: string;
    fail_on: string | null;
  }) =>
    json<ScanCreated>("/scans/directory", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
};

export type ReportFormat = "json" | "markdown" | "html" | "sarif";
const EXT: Record<ReportFormat, string> = { json: "json", markdown: "md", html: "html", sarif: "sarif" };

/** Download a report through fetch (so the bearer token is sent) and save it as a file. */
export async function downloadReport(scanId: string, format: ReportFormat): Promise<void> {
  const response = await request(`/scans/${encodeURIComponent(scanId)}/report${query({ format })}`);
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = `mcpaudit-${scanId}.${EXT[format]}`;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}
