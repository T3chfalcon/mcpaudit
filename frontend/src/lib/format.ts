import type { Severity, SourceLocation } from "./types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0, none: -1 };

// Chart colours (also used in legends). Chosen to stay distinguishable in light and dark themes.
export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#b91c1c",
  high: "#ea580c",
  medium: "#ca8a04",
  low: "#2563eb",
  info: "#64748b",
};

export const CATEGORIES: { code: string; label: string }[] = [
  { code: "CFG", label: "Configuration" },
  { code: "SEC", label: "Secrets" },
  { code: "TOOL", label: "Tool permissions" },
  { code: "INJ", label: "Prompt injection (heuristic)" },
  { code: "DEP", label: "Dependencies" },
  { code: "TRN", label: "Transport" },
  { code: "AUTH", label: "HTTP authorization" },
];

export const CLIENT_FORMATS = [
  "claude_desktop",
  "mcp_json",
  "claude_code_user",
  "cursor",
  "windsurf",
  "cline",
  "copilot",
  "vscode",
  "vscode_settings",
  "codex",
  "generic",
];

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function locationText(loc: SourceLocation): string {
  let s = loc.file || "(scan)";
  if (loc.line) s += `:${loc.line}`;
  return s;
}

export function formatBytes(n: number): string {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(0)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(0)} KiB`;
  return `${n} B`;
}

/** Only http(s) URLs are ever rendered as links. */
export function safeHref(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

export function totalCounts(c: Record<Severity, number>): number {
  return SEVERITIES.reduce((sum, s) => sum + (c[s] ?? 0), 0);
}
