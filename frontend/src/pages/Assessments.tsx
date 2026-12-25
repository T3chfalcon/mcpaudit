import { GitCompareArrows, Plus, Trash2, X } from "lucide-react";
import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { AssessmentTable } from "../components/AssessmentTable";
import { Button, EmptyState, ErrorState, LinkButton, Loading, PageHeader, Pagination, Panel, Select, useConfirm } from "../components/ui";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";

const PAGE = 25;

export function AssessmentsPage() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const offset = Number(params.get("offset") ?? "0") || 0;
  const project = params.get("project") ?? "";
  const { data, error, loading, reload } = useAsync(() => api.scans({ project_id: project || undefined, limit: PAGE, offset }), [project, offset]);
  const projects = useAsync(() => api.overview().then((o) => o.latest_per_project.map((s) => s.project_id).sort()), []);
  const [selected, setSelected] = useState<string[]>([]);
  const [actionError, setActionError] = useState<Error>();
  const [message, setMessage] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [dialog, confirm] = useConfirm();

  const setQuery = (next: { project?: string; offset?: number }) => {
    const p: Record<string, string> = {};
    const proj = next.project ?? project;
    if (proj) p.project = proj;
    if (next.offset) p.offset = String(next.offset);
    setParams(p);
  };

  const toggle = (id: string) => setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));

  const compare = () => {
    if (!data || selected.length !== 2) return;
    // The list is newest first: the later assessment is "head".
    const ordered = data.scans.filter((s) => selected.includes(s.scan_id));
    const [head, base] = ordered;
    if (head && base) navigate(`/compare?base=${encodeURIComponent(base.scan_id)}&head=${encodeURIComponent(head.scan_id)}`);
  };

  const removeSelected = async () => {
    const n = selected.length;
    const ok = await confirm({
      title: `Delete ${n} assessment${n === 1 ? "" : "s"}?`,
      body: (
        <p>
          The stored results, findings index, tool-definition snapshots and AI explanations of the selected assessment{n === 1 ? "" : "s"} are
          deleted from this server. This cannot be undone.
        </p>
      ),
      confirmLabel: `Delete ${n}`,
    });
    if (!ok) return;
    setBusy(true);
    setActionError(undefined);
    setMessage(undefined);
    let removed = 0;
    try {
      for (const id of selected) {
        await api.deleteScan(id);
        removed += 1;
      }
      setMessage(`Deleted ${removed} assessment${removed === 1 ? "" : "s"}.`);
      setSelected([]);
    } catch (e) {
      setActionError(new Error(`${removed} of ${n} deleted before an error: ${e instanceof Error ? e.message : String(e)}`));
    } finally {
      setBusy(false);
      reload();
    }
  };

  return (
    <>
      {dialog}
      <PageHeader
        crumbs={[{ label: "Results" }]}
        title="Assessments"
        meta={data ? <span>{data.total} stored{project ? ` for ${project}` : ""} · from the dashboard and the CLI</span> : undefined}
        actions={
          <LinkButton to="/new" variant="primary" icon={Plus}>
            New assessment
          </LinkButton>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Select aria-label="Project filter" value={project} onChange={(e) => setQuery({ project: e.target.value, offset: 0 })} className="w-56">
          <option value="">All projects</option>
          {(projects.data ?? []).map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
          {project && !(projects.data ?? []).includes(project) && <option value={project}>{project}</option>}
        </Select>
        {project && (
          <Button size="sm" variant="ghost" icon={X} onClick={() => setParams({})}>
            Clear filter
          </Button>
        )}
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted" aria-live="polite">
            {selected.length === 0 ? "Select two to compare" : `${selected.length} selected`}
          </span>
          <Button size="sm" icon={GitCompareArrows} disabled={selected.length !== 2} onClick={compare}>
            Compare selected
          </Button>
          <Button size="sm" variant="danger" icon={Trash2} disabled={selected.length === 0} busy={busy} onClick={() => void removeSelected()}>
            Delete
          </Button>
        </div>
      </div>

      {message && <p role="status" className="mb-3 text-sm text-ok">{message}</p>}
      {actionError && (
        <div className="mb-3">
          <ErrorState error={actionError} title="Deletion incomplete" />
        </div>
      )}

      {loading && !data ? (
        <Loading rows={6} />
      ) : error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : !data || data.total === 0 ? (
        <EmptyState title={project ? "No assessments for this project" : "No assessments yet"} action={<LinkButton to="/new" icon={Plus}>New assessment</LinkButton>}>
          Assessments from the dashboard and from <code className="text-xs">mcpaudit scan</code> (sharing this server&apos;s data directory) are listed here.
        </EmptyState>
      ) : (
        <Panel>
          <AssessmentTable scans={data.scans} label="Assessments" selectable selected={selected} onToggle={toggle} />
          <Pagination offset={offset} count={data.scans.length} total={data.total} pageSize={PAGE} onPage={(o) => setQuery({ offset: o })} />
        </Panel>
      )}
    </>
  );
}
