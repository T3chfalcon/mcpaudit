import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { AiPanel } from "../components/AiPanel";
import { Button, Card, EmptyState, ErrorBox, KindBadge, Loading, PageHeader, SeverityBadge, Stat, inputClass } from "../components/ui";
import { api, downloadReport, type ReportFormat } from "../lib/api";
import { SEVERITIES, SEVERITY_RANK, formatDate, locationText } from "../lib/format";
import type { CheckStatus, ScanResult } from "../lib/types";
import { useAsync } from "../lib/useAsync";

const STATUS_LABEL: Record<CheckStatus, string> = {
  passed: "Passed",
  failed: "With findings",
  skipped: "Skipped",
  error: "Could not be performed",
  not_applicable: "Not applicable",
};

function groupedChecks(result: ScanResult, status: CheckStatus) {
  const groups = new Map<string, { rule: string; reason: string; targets: number }>();
  for (const c of result.checks) {
    if (c.status !== status) continue;
    const key = `${c.rule_id}|${c.reason ?? ""}`;
    const g = groups.get(key) ?? { rule: c.rule_id, reason: c.reason ?? "", targets: 0 };
    g.targets += 1;
    groups.set(key, g);
  }
  return [...groups.values()].sort((a, b) => a.rule.localeCompare(b.rule));
}

export function ScanResultsPage() {
  const { scanId = "" } = useParams();
  const navigate = useNavigate();
  const { data, error, loading, reload } = useAsync(() => api.scan(scanId), [scanId]);
  const [severity, setSeverity] = useState("all");
  const [kind, setKind] = useState("all");
  const [text, setText] = useState("");
  const [showSuppressed, setShowSuppressed] = useState(true);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<Error>();

  const findings = useMemo(() => {
    if (!data) return [];
    const q = text.trim().toLowerCase();
    return data.findings
      .filter((f) => severity === "all" || f.severity === severity)
      .filter((f) => kind === "all" || f.kind === kind)
      .filter((f) => showSuppressed || !f.suppressed)
      .filter(
        (f) =>
          !q ||
          [f.rule_id, f.title, f.affected.name, f.location.file, f.evidence.summary].some((v) => v.toLowerCase().includes(q)),
      )
      .sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0));
  }, [data, severity, kind, text, showSuppressed]);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;

  const counts: Record<CheckStatus, number> = { passed: 0, failed: 0, skipped: 0, error: 0, not_applicable: 0 };
  data.checks.forEach((c) => (counts[c.status] += 1));
  const skipped = groupedChecks(data, "skipped");
  const errored = groupedChecks(data, "error");
  const problems = data.diagnostics.filter((d) => d.code !== "skip.symlink");
  const vulndb = data.vulndb;

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setActionError(undefined);
    try {
      await fn();
    } catch (e) {
      setActionError(e instanceof Error ? e : new Error(String(e)));
    } finally {
      setBusy(false);
    }
  };
  const exportAs = (format: ReportFormat) => void act(() => downloadReport(data.scan_id, format));
  const remove = () => {
    if (!window.confirm(`Delete scan ${data.scan_id}? This cannot be undone.`)) return;
    void act(async () => {
      await api.deleteScan(data.scan_id);
      navigate("/history");
    });
  };

  return (
    <>
      <PageHeader
        title={data.project_id}
        subtitle={
          <>
            Scan <span className="font-mono">{data.scan_id}</span> · {formatDate(data.finished_at)} · MCPAudit {data.scanner_version} ·{" "}
            {data.rules_executed.length} rules · {data.mode} mode
            {data.compared_with && (
              <>
                {" "}
                · tool definitions compared with <Link className="underline" to={`/scans/${encodeURIComponent(data.compared_with)}`}>{data.compared_with}</Link>
              </>
            )}
          </>
        }
        actions={
          <>
            <Button onClick={() => exportAs("html")} disabled={busy}>Export HTML</Button>
            <Button onClick={() => exportAs("markdown")} disabled={busy}>Markdown</Button>
            <Button onClick={() => exportAs("json")} disabled={busy}>JSON</Button>
            <Button onClick={() => exportAs("sarif")} disabled={busy}>SARIF</Button>
            <Button variant="danger" onClick={remove} disabled={busy}>Delete</Button>
          </>
        }
      />
      {actionError && <div className="mb-4"><ErrorBox error={actionError} /></div>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Risk rating" value={<SeverityBadge severity={data.summary.risk_rating} />} hint={`score ${data.summary.risk_score}/100 (${data.summary.scoring_version})`} />
        <Stat label="Findings" value={data.summary.counts_by_kind.finding ?? 0} hint="deterministic" />
        <Stat label="Indicators" value={data.summary.counts_by_kind.indicator ?? 0} hint="heuristic, validate manually" />
        <Stat label="Observations" value={data.summary.counts_by_kind.observation ?? 0} hint={`${data.summary.suppressed} suppressed`} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Checks">
          <dl className="grid grid-cols-2 gap-y-1 text-sm">
            {(Object.keys(STATUS_LABEL) as CheckStatus[]).map((s) => (
              <div key={s} className="contents">
                <dt className={s === "error" && counts.error ? "text-red-700 dark:text-red-300" : s === "skipped" && counts.skipped ? "text-amber-700 dark:text-amber-300" : ""}>
                  {STATUS_LABEL[s]}
                </dt>
                <dd className="text-right tabular-nums">{counts[s]}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 text-xs text-slate-500">Skipped checks were not evaluated and are never counted as passed.</p>
        </Card>
        <Card title="Severity">
          <dl className="grid grid-cols-2 gap-y-1 text-sm">
            {SEVERITIES.map((s) => (
              <div key={s} className="contents">
                <dt><SeverityBadge severity={s} /></dt>
                <dd className="text-right tabular-nums">{data.summary.counts[s]}</dd>
              </div>
            ))}
          </dl>
        </Card>
        <Card title="Inputs">
          <dl className="grid grid-cols-2 gap-y-1 text-sm">
            <dt>Files examined</dt><dd className="text-right tabular-nums">{data.inventory.files_examined}</dd>
            <dt>Files parsed</dt><dd className="text-right tabular-nums">{data.inventory.files_parsed}</dd>
            <dt>Unrecognised</dt><dd className="text-right tabular-nums">{data.inventory.unrecognised_count}</dd>
            <dt>MCP servers</dt><dd className="text-right tabular-nums">{data.inventory.servers.length}</dd>
            <dt>Tools</dt><dd className="text-right tabular-nums">{data.inventory.tools}</dd>
            <dt>Manifests</dt><dd className="text-right tabular-nums">{data.inventory.dependency_manifests}</dd>
          </dl>
          <p className={`mt-3 text-xs ${!vulndb?.available || vulndb.stale ? "text-amber-700 dark:text-amber-300" : "text-slate-500"}`}>
            Vulnerability data:{" "}
            {!vulndb?.available
              ? "not installed — known-vulnerability checks were skipped, not passed."
              : `${vulndb.source ?? "OSV"} snapshot ${formatDate(vulndb.snapshot_at)}${vulndb.stale ? " (stale)" : ""}`}
          </p>
        </Card>
      </div>

      {(skipped.length > 0 || errored.length > 0) && (
        <div className="mt-4">
          <Card title="Checks not performed">
            <ul className="space-y-1 text-sm">
              {errored.map((g) => (
                <li key={`e-${g.rule}-${g.reason}`}>
                  <span className="font-medium text-red-700 dark:text-red-300">Could not be performed</span>{" "}
                  <Link className="font-mono underline" to={`/rules/${g.rule}`}>{g.rule}</Link>: {g.reason} <span className="text-slate-500">({g.targets} target(s))</span>
                </li>
              ))}
              {skipped.map((g) => (
                <li key={`s-${g.rule}-${g.reason}`}>
                  <span className="font-medium text-amber-700 dark:text-amber-300">Skipped</span>{" "}
                  <Link className="font-mono underline" to={`/rules/${g.rule}`}>{g.rule}</Link>: {g.reason} <span className="text-slate-500">({g.targets} target(s))</span>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      )}

      <div className="mt-4">
        <Card title={`Results (${findings.length} of ${data.findings.length})`}>
          <div className="mb-3 grid gap-2 md:grid-cols-4">
            <label className="text-xs">
              <span className="sr-only">Severity filter</span>
              <select aria-label="Severity filter" value={severity} onChange={(e) => setSeverity(e.target.value)} className={inputClass}>
                <option value="all">All severities</option>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
            <label className="text-xs">
              <span className="sr-only">Kind filter</span>
              <select aria-label="Kind filter" value={kind} onChange={(e) => setKind(e.target.value)} className={inputClass}>
                <option value="all">All kinds</option>
                <option value="finding">Findings</option>
                <option value="indicator">Indicators</option>
                <option value="observation">Observations</option>
              </select>
            </label>
            <input aria-label="Search results" placeholder="Search rule, title, server, file…" value={text} onChange={(e) => setText(e.target.value)} className={inputClass} />
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={showSuppressed} onChange={(e) => setShowSuppressed(e.target.checked)} /> Show suppressed
            </label>
          </div>
          {data.findings.length === 0 ? (
            <EmptyState title="No results">Review skipped checks and limitations before treating this as a clean result.</EmptyState>
          ) : findings.length === 0 ? (
            <p className="py-6 text-center text-sm text-slate-500">No results match the filters.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-xs text-slate-500">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Severity</th>
                    <th className="py-2 pr-3 font-medium">Kind</th>
                    <th className="py-2 pr-3 font-medium">Rule</th>
                    <th className="py-2 pr-3 font-medium">Title</th>
                    <th className="py-2 pr-3 font-medium">Affected</th>
                    <th className="py-2 font-medium">Location</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {findings.map((f) => (
                    <tr key={f.id} className={f.suppressed ? "opacity-60" : ""}>
                      <td className="py-2 pr-3"><SeverityBadge severity={f.severity} /></td>
                      <td className="py-2 pr-3"><KindBadge kind={f.kind} /></td>
                      <td className="whitespace-nowrap py-2 pr-3 font-mono text-xs">{f.rule_id}</td>
                      <td className="py-2 pr-3">
                        <Link className="text-blue-700 hover:underline dark:text-blue-300" to={`/scans/${encodeURIComponent(data.scan_id)}/findings/${encodeURIComponent(f.id)}`}>
                          {f.title}
                        </Link>
                        <div className="text-xs text-slate-500">{f.evidence.summary}</div>
                        {f.suppressed && <div className="text-xs text-slate-500">Suppressed: {f.suppressed.justification}</div>}
                      </td>
                      <td className="py-2 pr-3 text-xs">{f.affected.name}</td>
                      <td className="py-2 font-mono text-xs">{locationText(f.location)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card title="MCP servers recognised">
          {data.inventory.servers.length === 0 ? (
            <p className="text-sm text-slate-500">None.</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {data.inventory.servers.map((s) => (
                <li key={`${s.location.file}${s.location.pointer}`}>
                  <span className="font-medium">{s.name}</span> <span className="text-slate-500">· {s.transport} · {s.client_format} · {locationText(s.location)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Input problems and unrecognised files">
          {problems.length === 0 && data.inventory.unrecognised_files.length === 0 ? (
            <p className="text-sm text-slate-500">None.</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {problems.map((d, i) => (
                <li key={`${d.code}-${d.file}-${i}`}>
                  <span className="font-mono text-xs text-amber-700 dark:text-amber-300">{d.code}</span> <span className="font-medium">{d.file}</span>{" "}
                  <span className="text-slate-500">{d.message}</span>
                </li>
              ))}
              {data.inventory.unrecognised_files.map((f) => (
                <li key={`u-${f}`}>
                  <span className="font-mono text-xs text-slate-500">unrecognised</span> {f} <span className="text-slate-500">— parsed, no MCP structure found</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="mt-4">
        <AiPanel scanId={data.scan_id} />
      </div>

      <div className="mt-4">
        <Card title="Limitations">
          <ul className="list-disc space-y-1 pl-4 text-sm text-slate-600 dark:text-slate-300">
            {data.limitations.map((l) => <li key={l}>{l}</li>)}
          </ul>
        </Card>
      </div>
    </>
  );
}
