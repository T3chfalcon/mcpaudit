// Application status shared by the shell and pages: server reachability, version and
// vulnerability-database freshness. Loaded once per page view from /settings.
import { createContext, useContext, type ReactNode } from "react";

import { api } from "./api";
import type { SettingsView } from "./types";
import { useAsync, type AsyncState } from "./useAsync";

const StatusContext = createContext<AsyncState<SettingsView> | null>(null);

export function StatusProvider({ children }: { children: ReactNode }) {
  const state = useAsync(() => api.settings(), []);
  return <StatusContext.Provider value={state}>{children}</StatusContext.Provider>;
}

/** Settings/status for the current server (must be used inside StatusProvider). */
export function useStatus(): AsyncState<SettingsView> {
  const ctx = useContext(StatusContext);
  if (!ctx) throw new Error("useStatus must be used inside StatusProvider");
  return ctx;
}

export type DbState = "fresh" | "stale" | "missing" | "unknown";

export function dbState(view: SettingsView | undefined): DbState {
  if (!view) return "unknown";
  if (!view.vulndb.available) return "missing";
  return view.vulndb.stale ? "stale" : "fresh";
}
