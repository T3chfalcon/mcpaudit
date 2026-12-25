import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { NavLink } from "react-router-dom";

import { getToken, onUnauthorized, setToken } from "../lib/api";
import { Button, inputClass } from "./ui";

const NAV = [
  { to: "/", label: "Overview", end: true },
  { to: "/scan", label: "New scan" },
  { to: "/history", label: "Scan history" },
  { to: "/rules", label: "Rule library" },
  { to: "/settings", label: "Settings" },
];

function TokenPrompt({ onDone }: { onDone: () => void }) {
  const [value, setValue] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setToken(value.trim() || null);
    onDone();
  };
  return (
    <form onSubmit={submit} className="mb-4 rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm dark:border-amber-800 dark:bg-amber-950">
      <p className="mb-2 font-medium">This MCPAudit server requires an API token.</p>
      <p className="mb-3 text-slate-600 dark:text-slate-300">
        Enter the value of <code>MCPAUDIT_API_TOKEN</code>. It is kept in this browser tab only (session storage).
      </p>
      <div className="flex gap-2">
        <label className="sr-only" htmlFor="token">
          API token
        </label>
        <input id="token" type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)} className={inputClass} />
        <Button type="submit" variant="primary">
          Use token
        </Button>
      </div>
    </form>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const [needsToken, setNeedsToken] = useState(false);
  useEffect(() => onUnauthorized(() => setNeedsToken(true)), []);

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 md:flex">
      <nav aria-label="Main" className="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 md:min-h-screen md:w-56 md:shrink-0 md:border-b-0 md:border-r">
        <div className="px-4 py-4">
          <div className="text-base font-semibold tracking-tight">MCPAudit</div>
          <div className="text-xs text-slate-500 dark:text-slate-400">MCP security assessment</div>
        </div>
        <ul className="flex gap-1 overflow-x-auto px-2 pb-2 md:flex-col md:pb-4">
          {NAV.map((item) => (
            <li key={item.to}>
              <NavLink
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `block whitespace-nowrap rounded-md px-3 py-1.5 text-sm ${
                    isActive
                      ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900"
                      : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                  }`
                }
              >
                {item.label}
              </NavLink>
            </li>
          ))}
        </ul>
        {getToken() && (
          <div className="hidden px-4 pb-4 md:block">
            <button type="button" className="text-xs text-slate-500 underline" onClick={() => { setToken(null); window.location.reload(); }}>
              Forget API token
            </button>
          </div>
        )}
      </nav>
      <main className="min-w-0 flex-1 px-4 py-6 md:px-8">
        <div className="mx-auto max-w-6xl">
          {needsToken && <TokenPrompt onDone={() => { setNeedsToken(false); window.location.reload(); }} />}
          {children}
        </div>
      </main>
    </div>
  );
}
