import {
  BookOpen,
  FileText,
  GitCompareArrows,
  LayoutGrid,
  ListChecks,
  Menu,
  Plus,
  Settings,
  ShieldAlert,
  X,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";

import { getToken, onUnauthorized, setToken } from "../lib/api";
import { formatStamp } from "../lib/format";
import { dbState, StatusProvider, useStatus } from "../lib/status";
import { Button, ICON, Input, Notice, cx } from "./ui";

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
}

const NAV: { group: string; items: NavItem[] }[] = [
  {
    group: "Assess",
    items: [
      { to: "/", label: "Overview", icon: LayoutGrid, end: true },
      { to: "/new", label: "New assessment", icon: Plus },
    ],
  },
  {
    group: "Results",
    items: [
      { to: "/assessments", label: "Assessments", icon: ListChecks },
      { to: "/findings", label: "Findings", icon: ShieldAlert },
      { to: "/compare", label: "History & comparison", icon: GitCompareArrows },
      { to: "/reports", label: "Reports", icon: FileText },
    ],
  },
  {
    group: "Reference",
    items: [{ to: "/rules", label: "Rules library", icon: BookOpen }],
  },
];

function TokenPrompt({ onDone }: { onDone: () => void }) {
  const [value, setValue] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setToken(value.trim() || null);
    onDone();
  };
  return (
    <form onSubmit={submit} className="mb-6">
      <Notice tone="warn" title="This MCPAudit server requires an API token">
        <p>
          Enter the value of <code className="text-xs">MCPAUDIT_API_TOKEN</code>. It is kept in this browser tab only (session storage) and sent
          as a bearer token.
        </p>
        <div className="mt-2.5 flex max-w-md gap-2">
          <label className="sr-only" htmlFor="token">
            API token
          </label>
          <Input id="token" type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)} />
          <Button type="submit" variant="primary">
            Use token
          </Button>
        </div>
      </Notice>
    </form>
  );
}

function StatusLine({ label, value, tone }: { label: string; value: ReactNode; tone: "ok" | "warn" | "danger" | "muted" }) {
  const dot = { ok: "bg-ok", warn: "bg-warn", danger: "bg-danger", muted: "bg-faint" }[tone];
  return (
    <div className="flex items-start gap-2">
      <span aria-hidden className={cx("mt-[7px] size-1.5 shrink-0 rounded-full", dot)} />
      <div className="min-w-0">
        <div className="text-2xs uppercase tracking-wide text-faint">{label}</div>
        <div className="truncate text-xs text-fg-2">{value}</div>
      </div>
    </div>
  );
}

function ServerStatus() {
  const { data, error, loading } = useStatus();
  const db = dbState(data);
  return (
    <div className="space-y-2.5 border-t border-line px-4 py-3" aria-label="Server status" role="group">
      <StatusLine
        label="Server"
        tone={error ? "danger" : loading && !data ? "muted" : "ok"}
        value={error ? "Unreachable or unauthorised" : data ? <span className="font-mono">MCPAudit {data.version}</span> : "Connecting…"}
      />
      <StatusLine
        label="Vulnerability data"
        tone={db === "fresh" ? "ok" : db === "stale" ? "warn" : db === "missing" ? "warn" : "muted"}
        value={
          db === "missing"
            ? "Not installed"
            : db === "unknown"
              ? "Unknown"
              : <span className="font-mono">{formatStamp(data?.vulndb.snapshot_at)}{db === "stale" ? " · stale" : ""}</span>
        }
      />
      <StatusLine label="Mode" tone="muted" value="Static analysis only" />
      {getToken() && (
        <button
          type="button"
          className="text-2xs text-muted underline underline-offset-2 hover:text-fg"
          onClick={() => {
            setToken(null);
            window.location.reload();
          }}
        >
          Forget API token
        </button>
      )}
    </div>
  );
}

function NavItemLink({ item, onNavigate }: { item: NavItem; onNavigate?: () => void }) {
  return (
    <NavLink
      to={item.to}
      end={item.end}
      onClick={onNavigate}
      className={({ isActive }) =>
        cx("relative flex h-8 items-center gap-2.5 rounded-md px-2 text-sm", isActive ? "bg-surface-2 font-medium text-fg" : "text-fg-2 hover:bg-surface-2 hover:text-fg")
      }
    >
      {({ isActive }) => (
        <>
          {isActive && <span aria-hidden className="absolute top-1.5 bottom-1.5 left-0 w-0.5 rounded-full bg-accent" />}
          <item.icon {...ICON} aria-hidden className={isActive ? "text-accent" : "text-muted"} />
          {item.label}
        </>
      )}
    </NavLink>
  );
}

function NavList({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav aria-label="Main" className="flex-1 overflow-y-auto px-2 py-3">
      {NAV.map((g) => (
        <div key={g.group} className="mb-4">
          <div className="px-2 pb-1 text-2xs font-medium uppercase tracking-wider text-faint">{g.group}</div>
          <ul>
            {g.items.map((item) => (
              <li key={item.to}>
                <NavItemLink item={item} onNavigate={onNavigate} />
              </li>
            ))}
          </ul>
        </div>
      ))}
      <div className="border-t border-line pt-3">
        <NavItemLink item={{ to: "/settings", label: "Settings", icon: Settings }} onNavigate={onNavigate} />
      </div>
    </nav>
  );
}

function Wordmark() {
  return (
    <div className="flex items-center gap-2">
      <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden className="text-accent">
        <rect x="1" y="1" width="16" height="16" rx="2" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path d="M5 12V6l4 4 4-4v6" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
      </svg>
      <span className="text-sm font-semibold tracking-tight text-fg">MCPAudit</span>
    </div>
  );
}

function Shell({ children }: { children: ReactNode }) {
  const [needsToken, setNeedsToken] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const location = useLocation();
  useEffect(() => onUnauthorized(() => setNeedsToken(true)), []);
  useEffect(() => setDrawer(false), [location.pathname]);
  useEffect(() => {
    if (!drawer) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setDrawer(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawer]);

  return (
    <div className="min-h-screen bg-canvas text-fg lg:grid lg:grid-cols-[220px_minmax(0,1fr)]">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-surface focus:px-3 focus:py-2">
        Skip to content
      </a>

      {/* Compact top bar below lg */}
      <div className="sticky top-0 z-30 flex h-12 items-center justify-between border-b border-line bg-surface px-4 lg:hidden">
        <Wordmark />
        <button
          type="button"
          aria-label={drawer ? "Close navigation" : "Open navigation"}
          aria-expanded={drawer}
          aria-controls="sidebar"
          onClick={() => setDrawer((d) => !d)}
          className="inline-flex size-8 items-center justify-center rounded-md text-fg-2 hover:bg-surface-2"
        >
          {drawer ? <X {...ICON} /> : <Menu {...ICON} />}
        </button>
      </div>
      {drawer && <div className="fixed inset-0 z-30 bg-fg/20 lg:hidden" aria-hidden onClick={() => setDrawer(false)} />}

      <aside
        id="sidebar"
        className={cx(
          "fixed inset-y-0 left-0 z-40 flex w-[260px] flex-col border-r border-line bg-surface transition-transform lg:sticky lg:top-0 lg:z-auto lg:h-screen lg:w-auto lg:translate-x-0",
          drawer ? "visible translate-x-0" : "invisible -translate-x-full lg:visible",
        )}
      >
        <div className="flex h-12 items-center border-b border-line px-4">
          <Wordmark />
        </div>
        <NavList onNavigate={() => setDrawer(false)} />
        <ServerStatus />
      </aside>

      <main id="main" className="min-w-0 px-4 py-6 sm:px-6 lg:px-8 lg:py-7">
        <div className="mx-auto max-w-[1280px]">
          {needsToken && (
            <TokenPrompt
              onDone={() => {
                setNeedsToken(false);
                window.location.reload();
              }}
            />
          )}
          {children}
        </div>
      </main>
    </div>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  return (
    <StatusProvider>
      <Shell>{children}</Shell>
    </StatusProvider>
  );
}
