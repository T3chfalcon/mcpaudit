import { RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { FindingRows } from "../components/FindingRows";
import { Button, EmptyState, ErrorState, Input, Loading, PageHeader, Pagination, Panel, Segmented, Select, SeverityDot, cx } from "../components/ui";
import { api } from "../lib/api";
import { CATEGORIES, SEVERITIES, SEVERITY_LABEL } from "../lib/format";
import type { FindingFilters } from "../lib/types";
import { useAsync } from "../lib/useAsync";

const PAGE = 50;

function readFilters(p: URLSearchParams): Required<Pick<FindingFilters, "scope" | "sort">> & FindingFilters {
  return {
    scope: p.get("scope") === "all" ? "all" : "latest",
    severity: p.getAll("severity"),
    kind: p.getAll("kind"),
    confidence: p.getAll("confidence"),
    category: p.getAll("category"),
    rule_id: p.get("rule") ?? undefined,
    project_id: p.get("project") ?? undefined,
    include_suppressed: p.get("suppressed") === "1",
    sort: (["severity", "newest", "rule"].includes(p.get("sort") ?? "") ? p.get("sort") : "severity") as "severity" | "newest" | "rule",
    offset: Number(p.get("offset") ?? "0") || 0,
  };
}

export function FindingsPage() {
  const [params, setParams] = useSearchParams();
  const f = readFilters(params);
  const key = params.toString();
  const { data, error, loading, reload } = useAsync(() => api.findings({ ...f, limit: PAGE }), [key]);
  const projects = useAsync(() => api.overview().then((o) => o.latest_per_project.map((s) => s.project_id).sort()), []);
  const [rule, setRule] = useState(f.rule_id ?? "");
  useEffect(() => setRule(f.rule_id ?? ""), [f.rule_id]);

  const update = (mutate: (p: URLSearchParams) => void) => {
    const next = new URLSearchParams(params);
    mutate(next);
    next.delete("offset");
    setParams(next);
  };
  const setOne = (name: string, value: string | undefined) => update((p) => (value ? p.set(name, value) : p.delete(name)));
  const toggleMulti = (name: string, value: string) =>
    update((p) => {
      const cur = p.getAll(name);
      p.delete(name);
      (cur.includes(value) ? cur.filter((v) => v !== value) : [...cur, value]).forEach((v) => p.append(name, v));
    });
  const filtered = ["severity", "kind", "confidence", "category", "rule", "project", "suppressed"].some((k) => params.has(k));

  return (
    <>
      <PageHeader
        crumbs={[{ label: "Results" }]}
        title="Findings"
        meta={
          <span>
            {f.scope === "latest" ? "Latest assessment of each project" : "Every stored assessment"}
            {data && ` · ${data.total} result${data.total === 1 ? "" : "s"}`}
          </span>
        }
      />

      <div className="mb-3 space-y-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Segmented
            label="Scope"
            value={f.scope}
            onChange={(v) => setOne("scope", v === "all" ? "all" : undefined)}
            options={[
              { value: "latest", label: "Latest per project" },
              { value: "all", label: "All assessments" },
            ]}
          />
          <div role="group" aria-label="Severity filter" className="flex flex-wrap items-center gap-1">
            {SEVERITIES.map((s) => {
              const on = f.severity?.includes(s) ?? false;
              return (
                <button
                  key={s}
                  type="button"
                  aria-pressed={on}
                  onClick={() => toggleMulti("severity", s)}
                  className={cx(
                    "inline-flex h-7 items-center gap-1.5 rounded-md border px-2 text-xs",
                    on ? "border-accent bg-accent-soft font-medium text-fg" : "border-line-strong bg-surface text-fg-2 hover:bg-surface-2",
                  )}
                >
                  <SeverityDot severity={s} />
                  {SEVERITY_LABEL[s]}
                </button>
              );
            })}
          </div>
          <div className="ml-auto flex items-center gap-2">
            <label htmlFor="sort" className="text-xs text-muted">
              Sort
            </label>
            <Select id="sort" value={f.sort} onChange={(e) => setOne("sort", e.target.value === "severity" ? undefined : e.target.value)} className="h-7 w-36 text-xs">
              <option value="severity">Severity</option>
              <option value="newest">Newest assessment</option>
              <option value="rule">Rule ID</option>
            </Select>
          </div>
        </div>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
          <Select aria-label="Category filter" value={f.category?.[0] ?? ""} onChange={(e) => setOne("category", e.target.value || undefined)} className="h-7 text-xs">
            <option value="">All categories</option>
            {CATEGORIES.map((c) => (
              <option key={c.code} value={c.code}>
                {c.code} · {c.label}
              </option>
            ))}
          </Select>
          <Select aria-label="Type filter" value={f.kind?.[0] ?? ""} onChange={(e) => setOne("kind", e.target.value || undefined)} className="h-7 text-xs">
            <option value="">All types</option>
            <option value="finding">Findings</option>
            <option value="indicator">Indicators</option>
            <option value="observation">Observations</option>
          </Select>
          <Select aria-label="Confidence filter" value={f.confidence?.[0] ?? ""} onChange={(e) => setOne("confidence", e.target.value || undefined)} className="h-7 text-xs">
            <option value="">Any confidence</option>
            <option value="high">High confidence</option>
            <option value="medium">Medium confidence</option>
            <option value="low">Low confidence</option>
          </Select>
          <Select aria-label="Assessment filter" value={f.project_id ?? ""} onChange={(e) => setOne("project", e.target.value || undefined)} className="h-7 text-xs">
            <option value="">All projects</option>
            {(projects.data ?? []).map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
            {f.project_id && !(projects.data ?? []).includes(f.project_id) && <option value={f.project_id}>{f.project_id}</option>}
          </Select>
          <Select aria-label="Status filter" value={f.include_suppressed ? "1" : ""} onChange={(e) => setOne("suppressed", e.target.value || undefined)} className="h-7 text-xs">
            <option value="">Open only</option>
            <option value="1">Open and suppressed</option>
          </Select>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setOne("rule", rule.trim().toUpperCase() || undefined);
            }}
          >
            <Input aria-label="Rule ID filter" placeholder="Rule ID" value={rule} onChange={(e) => setRule(e.target.value)} onBlur={() => setOne("rule", rule.trim().toUpperCase() || undefined)} className="h-7 font-mono text-xs" />
          </form>
        </div>
        {filtered && (
          <Button size="sm" variant="ghost" icon={RotateCcw} onClick={() => setParams(f.scope === "all" ? { scope: "all" } : {})}>
            Reset filters
          </Button>
        )}
      </div>

      {loading && !data ? (
        <Loading rows={8} />
      ) : error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : !data || data.total === 0 ? (
        <EmptyState title={filtered ? "No results match these filters" : "No open results"}>
          {filtered
            ? "Change or reset the filters."
            : f.scope === "latest"
              ? "No project's latest assessment has open results. Check each assessment's coverage before reading this as clean."
              : "No stored assessment has open results."}
        </EmptyState>
      ) : (
        <Panel>
          <FindingRows rows={data.findings} label="Findings" showProject />
          <Pagination offset={f.offset ?? 0} count={data.findings.length} total={data.total} pageSize={PAGE} onPage={(o) => setParams((p) => { const n = new URLSearchParams(p); if (o) n.set("offset", String(o)); else n.delete("offset"); return n; })} />
        </Panel>
      )}
    </>
  );
}
