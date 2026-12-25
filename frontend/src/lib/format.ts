import type { Severity, SourceLocation } from "./types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0, none: -1 };

export const SEVERITY_LABEL: Record<string, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
  none: "None",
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

export function categoryOf(ruleId: string): string {
  return ruleId.split("-")[1] ?? "";
}

export function categoryLabel(code: string): string {
  return CATEGORIES.find((c) => c.code === code)?.label ?? code;
}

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

/** Compact, sortable-looking timestamp for tables: 2026-12-25 09:47 (local time). */
export function formatStamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** "3 minutes ago", "2 days ago"; falls back to the date beyond 30 days. */
export function formatRelative(iso: string | null | undefined, now: Date = new Date()): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const s = Math.round((now.getTime() - d.getTime()) / 1000);
  if (s < 0) return formatStamp(iso);
  if (s < 60) return "just now";
  const units: [number, string][] = [
    [60, "minute"],
    [3600, "hour"],
    [86400, "day"],
  ];
  if (s >= 30 * 86400) return formatStamp(iso);
  const [size, name] = s >= 86400 ? units[2]! : s >= 3600 ? units[1]! : units[0]!;
  const n = Math.floor(s / size);
  return `${n} ${name}${n === 1 ? "" : "s"} ago`;
}

export function shortId(id: string, n = 8): string {
  return id.length > n ? id.slice(0, n) : id;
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
