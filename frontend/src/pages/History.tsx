import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { ScanTable } from "../components/ScanTable";
import { Button, Card, EmptyState, ErrorBox, KindBadge, Loading, PageHeader, SeverityBadge, TextLink, inputClass } from "../components/ui";
import { api, downloadReport } from "../lib/api";
import type { FindingRef } from "../lib/types";
import { useAsync } from "../lib/useAsync";

const PAGE = 25;

function RefList({ items, scanId, empty }: { items: FindingRef[]; scanId: string; empty: string }) {
  if (items.length === 0) return <p className="text-sm text-slate-500">{empty}</p>;
  return (
    <ul className="divide-y divide-slate-100 text-sm dark:divide-slate-800">
      {items.map((f) => (
        <li key={f.finding_id} className="flex flex-wrap items-center gap-2 py-1.5">
          <SeverityBadge severity={f.severity} /> <KindBadge kind={f.kind} />
          <span className="font-mono text-xs">{f.rule_id}</span>
          <Link className="text-blue-700 hover:underline dark:text-blue-300" to={`/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(f.finding_id)}`}>
            {f.title}
          </Link>
          <span className="text-xs text-slate-500">{f.affected} · {f.location}</span>
        </li>
      ))}
    </ul>
  );
}

export function ComparePanel({ base, head }: { base: string; head: string }) {
  const { data, error, loading } = useAsync(() => api.compare(base, head), [base, head]);
  if (loading && !data) return <Loading label="Comparing…" />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return null;
  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-600 dark:text-slate-300">
        Comparing <span className="font-mono">{base}</span> (earlier) with <span className="font-mono">{head}</span> (later). Results are
        matched by stable finding ID; suppressed results are excluded.
      </p>
      <Card title={`New (${data.new.length})`}>
        <RefList items={data.new} scanId={head} empty="No new results." />
      </Card>
      <Card title={`Resolved (${data.resolved.length})`}>
        <RefList items={data.resolved} scanId={base} empty="Nothing was resolved." />
      </Card>
      <Card title={`Unchanged (${data.unchanged.length})`}>
        <RefList items={data.unchanged} scanId={head} empty="No unchanged results." />
      </Card>
    </div>
  );
}

export function HistoryPage() {
  const [params, setParams] = useSearchParams();
  const [project, setProject] = useState(params.get("project") ?? "");
  const offset = Number(params.get("offset") ?? "0") || 0;
  const projectFilter = params.get("project") ?? undefined;
  const { data, error, loading, reload } = useAsync(
    () => api.scans({ project_id: projectFilter, limit: PAGE, offset }),
    [projectFilter, offset],
  );
  const [selected, setSelected] = useState<string[]>([]);
  const [compare, setCompare] = useState<{ base: string; head: string }>();
  const [actionError, setActionError] = useState<Error>();

  const toggle = (id: string) =>
    setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id].slice(-2)));

  const startCompare = () => {
    if (!data || selected.length !== 2) return;
    const order = data.scans.filter((s) => selected.includes(s.scan_id));
    // The list is newest first: the later scan is "head".
    const [head, base] = order;
    if (head && base) setCompare({ base: base.scan_id, head: head.scan_id });
  };

  const run = async (fn: () => Promise<unknown>) => {
    setActionError(undefined);
    try {
      await fn();
    } catch (e) {
      setActionError(e instanceof Error ? e : new Error(String(e)));
    }
  };

  const removeSelected = () => {
    if (!window.confirm(`Delete ${selected.length} scan(s)? This cannot be undone.`)) return;
    void run(async () => {
      for (const id of selected) await api.deleteScan(id);
      setSelected([]);
      setCompare(undefined);
      reload();
    });
  };

  return (
    <>
      <PageHeader
        title="Scan history"
        subtitle="Scans from the dashboard and from the CLI (when they share a data directory)."
        actions={
          <>
            <Button variant="primary" disabled={selected.length !== 2} onClick={startCompare}>
              Compare selected
            </Button>
            <Button disabled={selected.length !== 1} onClick={() => void run(() => downloadReport(selected[0] ?? "", "html"))}>
              Export HTML
            </Button>
            <Button variant="danger" disabled={selected.length === 0} onClick={removeSelected}>
              Delete
            </Button>
          </>
        }
      />
      {actionError && <div className="mb-4"><ErrorBox error={actionError} /></div>}
      <form
        className="mb-3 flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setParams(project.trim() ? { project: project.trim() } : {});
        }}
      >
        <input aria-label="Project filter" placeholder="Filter by project ID" value={project} onChange={(e) => setProject(e.target.value)} className={`${inputClass} max-w-xs`} />
        <Button type="submit">Filter</Button>
        {projectFilter && (
          <Button onClick={() => { setProject(""); setParams({}); }}>Clear</Button>
        )}
      </form>
      {loading && !data ? (
        <Loading />
      ) : error ? (
        <ErrorBox error={error} onRetry={reload} />
      ) : !data || data.total === 0 ? (
        <EmptyState title={projectFilter ? "No scans for this project" : "No scans yet"}>
          Start one from <TextLink to="/scan">New scan</TextLink>.
        </EmptyState>
      ) : (
        <Card>
          <p className="mb-2 text-xs text-slate-500">Select two scans to compare them, or one to export.</p>
          <ScanTable scans={data.scans} selectable selected={selected} onToggle={toggle} />
          <div className="mt-3 flex items-center justify-between text-sm text-slate-500">
            <span>
              {offset + 1}–{offset + data.scans.length} of {data.total}
            </span>
            <span className="flex gap-2">
              <Button disabled={offset === 0} onClick={() => setParams({ ...(projectFilter ? { project: projectFilter } : {}), offset: String(Math.max(0, offset - PAGE)) })}>
                Previous
              </Button>
              <Button disabled={offset + PAGE >= data.total} onClick={() => setParams({ ...(projectFilter ? { project: projectFilter } : {}), offset: String(offset + PAGE) })}>
                Next
              </Button>
            </span>
          </div>
        </Card>
      )}
      {compare && (
        <div className="mt-6">
          <h2 className="mb-3 text-lg font-semibold">Comparison</h2>
          <ComparePanel base={compare.base} head={compare.head} />
        </div>
      )}
    </>
  );
}
