import { ArrowRight } from "lucide-react";
import { useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { findingHref } from "../components/FindingRows";
import {
  EmptyState,
  ErrorState,
  Loading,
  Mono,
  Notice,
  PageHeader,
  Panel,
  Section,
  Select,
  SeverityCounts,
  SeverityTag,
  TableScroll,
  cx,
} from "../components/ui";
import { api } from "../lib/api";
import { SEVERITIES, SEVERITY_RANK, formatStamp, locationText, shortId } from "../lib/format";
import type { Comparison, FindingRef, ScanResult, Severity } from "../lib/types";
import { useAsync } from "../lib/useAsync";

function countBySeverity(items: FindingRef[]): Record<Severity, number> {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Severity, number>;
  items.forEach((f) => (c[f.severity] += 1));
  return c;
}

function RefTable({ items, scanId, empty, label }: { items: FindingRef[]; scanId: string; empty: string; label: string }) {
  if (items.length === 0) return <p className="px-3 py-3 text-sm text-muted">{empty}</p>;
  const sorted = [...items].sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || a.rule_id.localeCompare(b.rule_id));
  return (
    <TableScroll label={label}>
      <table className="table">
        <thead>
          <tr>
            <th className="w-24">Severity</th>
            <th>Result</th>
            <th>Affected</th>
            <th>Location</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((f) => (
            <tr key={f.finding_id} className="row-link">
              <td>
                <SeverityTag severity={f.severity} />
              </td>
              <td className="min-w-64">
                <Link to={findingHref(scanId, f.finding_id)} className="text-fg hover:text-accent hover:underline">
                  {f.title}
                </Link>
                <div className="text-muted">
                  <Mono>{f.rule_id}</Mono> <span className="text-xs">· {f.kind}</span>
                </div>
              </td>
              <td className="max-w-56 text-fg-2 [overflow-wrap:anywhere]">{f.affected}</td>
              <td>
                <Mono className="text-fg-2">{f.location}</Mono>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  );
}

interface InputChange {
  label: string;
  before: string;
  after: string;
}

function inputChanges(base: ScanResult, head: ScanResult) {
  const key = (s: ScanResult["inventory"]["servers"][number]) => `${s.name}\u0000${s.location.file}`;
  const b = new Map(base.inventory.servers.map((s) => [key(s), s]));
  const h = new Map(head.inventory.servers.map((s) => [key(s), s]));
  const added = [...h.entries()].filter(([k]) => !b.has(k)).map(([, s]) => s);
  const removed = [...b.entries()].filter(([k]) => !h.has(k)).map(([, s]) => s);
  const transport = [...h.entries()].filter(([k, s]) => b.has(k) && b.get(k)!.transport !== s.transport).map(([, s]) => s);
  const facts: InputChange[] = [
    { label: "Files parsed", before: String(base.inventory.files_parsed), after: String(head.inventory.files_parsed) },
    { label: "MCP servers", before: String(base.inventory.servers.length), after: String(head.inventory.servers.length) },
    { label: "Tools", before: String(base.inventory.tools), after: String(head.inventory.tools) },
    { label: "Dependency manifests", before: String(base.inventory.dependency_manifests), after: String(head.inventory.dependency_manifests) },
    { label: "Scanner version", before: base.scanner_version, after: head.scanner_version },
    { label: "Rule set", before: base.ruleset_version, after: head.ruleset_version },
    { label: "Vulnerability data", before: base.vulndb?.available ? formatStamp(base.vulndb.snapshot_at) : "not installed", after: head.vulndb?.available ? formatStamp(head.vulndb.snapshot_at) : "not installed" },
  ];
  const toolChanges = head.findings.filter((f) => f.rule_id === "MCP-TOOL-010");
  const engineChanged = base.scanner_version !== head.scanner_version || base.ruleset_version !== head.ruleset_version;
  return { added, removed, transport, facts, toolChanges, engineChanged };
}

function ComparisonView({ base, head }: { base: string; head: string }) {
  const cmp = useAsync(() => api.compare(base, head), [base, head]);
  const scans = useAsync(() => Promise.all([api.scan(base), api.scan(head)]), [base, head]);
  if ((cmp.loading && !cmp.data) || (scans.loading && !scans.data)) return <Loading rows={6} label="Comparing…" />;
  if (cmp.error) return <ErrorState error={cmp.error} onRetry={cmp.reload} title="Comparison failed" />;
  if (scans.error) return <ErrorState error={scans.error} onRetry={scans.reload} />;
  if (!cmp.data || !scans.data) return null;
  const c: Comparison = cmp.data;
  const [b, h] = scans.data;
  const ch = inputChanges(b, h);
  const changed = ch.facts.filter((f) => f.before !== f.after);

  return (
    <div className="space-y-10">
      <Panel>
        <div className="grid divide-y divide-line md:grid-cols-[1fr_auto_1fr] md:divide-y-0">
          {[b, h].map((s, i) => (
            <div key={s.scan_id} className={cx("px-4 py-3", i === 1 && "md:order-3")}>
              <div className="text-2xs font-medium uppercase tracking-wide text-muted">{i === 0 ? "Base (earlier)" : "Head (later)"}</div>
              <Link to={`/assessments/${encodeURIComponent(s.scan_id)}`} className="mt-1 block font-medium text-fg hover:text-accent hover:underline">
                {s.project_id}
              </Link>
              <div className="flex flex-wrap gap-x-3 text-xs text-muted">
                <Mono>{shortId(s.scan_id)}</Mono>
                <Mono>{formatStamp(s.finished_at)}</Mono>
              </div>
              <div className="mt-1.5 flex items-center gap-2">
                <SeverityTag severity={s.summary.risk_rating} />
                <span className="text-xs text-muted tabular-nums">{s.summary.risk_score}</span>
              </div>
            </div>
          ))}
          <div className="hidden items-center px-2 text-faint md:order-2 md:flex">
            <ArrowRight size={18} aria-hidden />
          </div>
        </div>
      </Panel>

      {b.project_id !== h.project_id && (
        <Notice tone="warn" title="Different projects">
          These assessments belong to different projects. Results are matched by stable finding ID, so most will appear as new and resolved.
        </Notice>
      )}

      <Section title="Changes in the input" description="What changed in the scanned material, or in MCPAudit itself, between the two assessments.">
        <div className="space-y-4">
          {ch.engineChanged && (
            <Notice tone="warn" title="Scanner or rule set changed">
              Differences in results may come from changed detection rules, not only from changed inputs.
            </Notice>
          )}
          <Panel>
            <TableScroll label="Input facts">
              <table className="table">
                <thead>
                  <tr>
                    <th>Input</th>
                    <th>Base</th>
                    <th>Head</th>
                  </tr>
                </thead>
                <tbody>
                  {ch.facts.map((f) => (
                    <tr key={f.label}>
                      <td className="text-fg-2">{f.label}</td>
                      <td>
                        <Mono className="text-muted">{f.before}</Mono>
                      </td>
                      <td>
                        <Mono className={f.before !== f.after ? "font-semibold text-fg" : "text-muted"}>{f.after}</Mono>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableScroll>
          </Panel>
          <div className="grid gap-6 md:grid-cols-2">
            <div>
              <h3 className="mb-1.5 text-xs font-medium text-fg-2">Servers added or removed</h3>
              {ch.added.length + ch.removed.length + ch.transport.length === 0 ? (
                <p className="text-sm text-muted">The same MCP servers are defined in both.</p>
              ) : (
                <ul className="space-y-1 text-sm">
                  {ch.added.map((s) => (
                    <li key={`a-${s.name}-${s.location.file}`}>
                      <span className="font-mono text-xs text-ok">+ added</span> <span className="text-fg">{s.name}</span> <Mono className="text-muted">{locationText(s.location)}</Mono>
                    </li>
                  ))}
                  {ch.removed.map((s) => (
                    <li key={`r-${s.name}-${s.location.file}`}>
                      <span className="font-mono text-xs text-danger">− removed</span> <span className="text-fg">{s.name}</span> <Mono className="text-muted">{locationText(s.location)}</Mono>
                    </li>
                  ))}
                  {ch.transport.map((s) => (
                    <li key={`t-${s.name}-${s.location.file}`}>
                      <span className="font-mono text-xs text-warn">~ transport</span> <span className="text-fg">{s.name}</span> now <Mono>{s.transport}</Mono>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h3 className="mb-1.5 text-xs font-medium text-fg-2">Changed tool definitions (MCP-TOOL-010 in head)</h3>
              {h.compared_with === null && ch.toolChanges.length === 0 ? (
                <p className="text-sm text-muted">The head assessment had no earlier tool definitions of its project to compare with.</p>
              ) : ch.toolChanges.length === 0 ? (
                <p className="text-sm text-muted">No tool definition changed.</p>
              ) : (
                <ul className="space-y-1 text-sm">
                  {ch.toolChanges.map((f) => (
                    <li key={f.id}>
                      <Link to={findingHref(h.scan_id, f.id)} className="text-fg hover:text-accent hover:underline">
                        {f.affected.name}
                      </Link>{" "}
                      <span className="text-xs text-muted">{f.evidence.summary}</span>
                    </li>
                  ))}
                </ul>
              )}
              {h.compared_with && h.compared_with !== b.scan_id && (
                <p className="mt-1.5 text-xs text-muted">
                  Note: tool definitions in head were compared with <Mono>{shortId(h.compared_with)}</Mono>, the project&apos;s previous assessment, not necessarily this base.
                </p>
              )}
            </div>
          </div>
          {changed.length === 0 && ch.added.length + ch.removed.length === 0 && (
            <p className="text-xs text-muted">No change detected in input counts, versions or server definitions. Content inside files may still differ.</p>
          )}
        </div>
      </Section>

      <Section title="Changes in the results" description="Matched by stable finding ID. Suppressed results are excluded.">
        <div className="mb-4 grid gap-px overflow-hidden rounded-md border border-line bg-line sm:grid-cols-3">
          {[
            { label: "New", items: c.new, tone: "text-danger" },
            { label: "Resolved", items: c.resolved, tone: "text-ok" },
            { label: "Persistent", items: c.unchanged, tone: "text-fg" },
          ].map((g) => (
            <div key={g.label} className="bg-surface px-4 py-3">
              <div className="flex items-baseline justify-between">
                <span className="text-2xs font-medium uppercase tracking-wide text-muted">{g.label}</span>
                <span className={cx("text-lg font-semibold tabular-nums", g.items.length ? g.tone : "text-muted")}>{g.items.length}</span>
              </div>
              <div className="mt-1">
                <SeverityCounts counts={countBySeverity(g.items)} include={SEVERITIES} />
              </div>
            </div>
          ))}
        </div>
        <div className="space-y-6">
          <div>
            <h3 className="mb-2 text-xs font-medium text-fg-2">New in head ({c.new.length})</h3>
            <Panel>
              <RefTable items={c.new} scanId={head} empty="No new results." label="New results" />
            </Panel>
          </div>
          <div>
            <h3 className="mb-2 text-xs font-medium text-fg-2">Resolved since base ({c.resolved.length})</h3>
            <Panel>
              <RefTable items={c.resolved} scanId={base} empty="Nothing was resolved." label="Resolved results" />
            </Panel>
          </div>
          <details className="group">
            <summary className="cursor-pointer text-xs font-medium text-fg-2 hover:text-fg">Persistent in both ({c.unchanged.length})</summary>
            <div className="mt-2">
              <Panel>
                <RefTable items={c.unchanged} scanId={head} empty="No persistent results." label="Persistent results" />
              </Panel>
            </div>
          </details>
        </div>
      </Section>
    </div>
  );
}

export function ComparePage() {
  const [params, setParams] = useSearchParams();
  const project = params.get("project") ?? "";
  const base = params.get("base") ?? "";
  const head = params.get("head") ?? "";
  const projects = useAsync(() => api.overview().then((o) => o.latest_per_project.map((s) => s.project_id).sort()), []);
  const history = useAsync(() => (project ? api.scans({ project_id: project, limit: 50 }) : Promise.resolve(null)), [project]);

  // Defaults inside a project: head = newest (or the given head), base = the one before it.
  const scans = useMemo(() => history.data?.scans ?? [], [history.data]);
  const headId = head || scans[0]?.scan_id || "";
  const headIndex = scans.findIndex((s) => s.scan_id === headId);
  const baseId = base || (headIndex >= 0 ? scans[headIndex + 1]?.scan_id : "") || "";

  const set = (next: Record<string, string>) => {
    const p: Record<string, string> = {};
    const merged = { project, base, head, ...next };
    for (const [k, v] of Object.entries(merged)) if (v) p[k] = v;
    setParams(p);
  };

  return (
    <>
      <PageHeader
        crumbs={[{ label: "Results" }]}
        title="History & comparison"
        meta="Compare two assessments: what changed in the inputs, and what changed in the results."
      />

      <div className="grid gap-x-10 gap-y-8 xl:grid-cols-[300px_minmax(0,1fr)]">
        <aside className="min-w-0 space-y-4" aria-label="Choose assessments">
          <div>
            <label htmlFor="cmp-project" className="mb-1 block text-xs font-medium text-fg-2">
              Project
            </label>
            <Select id="cmp-project" value={project} onChange={(e) => setParams(e.target.value ? { project: e.target.value } : {})}>
              <option value="">Choose a project…</option>
              {(projects.data ?? []).map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
              {project && !(projects.data ?? []).includes(project) && <option value={project}>{project}</option>}
            </Select>
          </div>
          {project &&
            (history.loading && !history.data ? (
              <Loading rows={5} />
            ) : history.error ? (
              <ErrorState error={history.error} onRetry={history.reload} />
            ) : scans.length === 0 ? (
              <p className="text-sm text-muted">No assessments for this project.</p>
            ) : (
              <Panel>
                <table className="table">
                  <thead>
                    <tr>
                      <th>Assessment</th>
                      <th className="text-center">Base</th>
                      <th className="text-center">Head</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scans.map((s) => (
                      <tr key={s.scan_id}>
                        <td>
                          <Mono className="text-fg-2">{formatStamp(s.finished_at)}</Mono>
                          <div className="mt-0.5 flex items-center gap-2">
                            <SeverityTag severity={s.risk_rating} compact />
                            <Mono className="text-faint">{shortId(s.scan_id)}</Mono>
                          </div>
                        </td>
                        <td className="text-center">
                          <input type="radio" name="base" aria-label={`Use ${s.scan_id} as base`} checked={s.scan_id === baseId} onChange={() => set({ base: s.scan_id, head: headId })} className="size-3.5" />
                        </td>
                        <td className="text-center">
                          <input type="radio" name="head" aria-label={`Use ${s.scan_id} as head`} checked={s.scan_id === headId} onChange={() => set({ head: s.scan_id, base: baseId })} className="size-3.5" />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </Panel>
            ))}
          {project && scans.length > 0 && <p className="text-xs text-muted">Newest first. Head should be the later assessment.</p>}
        </aside>

        <div className="min-w-0">
          {baseId && headId && baseId !== headId ? (
            <ComparisonView base={baseId} head={headId} />
          ) : baseId && baseId === headId ? (
            <Notice tone="warn">Base and head are the same assessment. Choose two different ones.</Notice>
          ) : project && scans.length === 1 ? (
            <EmptyState title="Only one assessment of this project">Assess it again to compare. Tool-definition changes are detected automatically from the second assessment.</EmptyState>
          ) : (
            <EmptyState title="Choose what to compare">
              Pick a project and two of its assessments, or select two assessments on the{" "}
              <Link to="/assessments" className="text-accent hover:underline">
                Assessments
              </Link>{" "}
              page.
            </EmptyState>
          )}
        </div>
      </div>
    </>
  );
}
