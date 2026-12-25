import { Bar, BarChart, CartesianGrid, Cell, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { ScanTable } from "../components/ScanTable";
import { Card, EmptyState, ErrorBox, Loading, PageHeader, Stat, TextLink } from "../components/ui";
import { api } from "../lib/api";
import { SEVERITIES, SEVERITY_COLOR, formatDate, totalCounts } from "../lib/format";
import { useAsync } from "../lib/useAsync";

export function OverviewPage() {
  const { data, error, loading, reload } = useAsync(() => api.overview(), []);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;

  if (data.total_scans === 0) {
    return (
      <>
        <PageHeader title="Overview" />
        <EmptyState title="No scans yet">
          Run a scan from <TextLink to="/scan">New scan</TextLink> or the CLI (<code>mcpaudit scan .</code>). Figures on
          this page are computed only from stored scans.
        </EmptyState>
      </>
    );
  }

  const open = data.open_findings_latest;
  const severityData = SEVERITIES.map((s) => ({ severity: s, count: open[s] ?? 0 }));
  const trendData = data.trend.map((p) => ({ ...p, label: formatDate(p.finished_at) }));

  return (
    <>
      <PageHeader title="Overview" subtitle="Computed from the scans stored on this MCPAudit server." />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Scans stored" value={data.total_scans} />
        <Stat label="Projects" value={data.total_projects} />
        <Stat label="Open results" value={totalCounts(open)} hint="in each project's latest scan" />
        <Stat label="Results across all scans" value={data.findings_all_scans} hint="including suppressed" />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card title="Open results by severity (latest scan per project)">
          <div className="h-56" aria-label="Severity breakdown chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="currentColor" strokeOpacity={0.15} vertical={false} />
                <XAxis dataKey="severity" tick={{ fontSize: 12 }} stroke="currentColor" />
                <YAxis allowDecimals={false} tick={{ fontSize: 12 }} stroke="currentColor" />
                <Tooltip />
                <Bar dataKey="count" name="Results" isAnimationActive={false}>
                  {severityData.map((d) => (
                    <Cell key={d.severity} fill={SEVERITY_COLOR[d.severity]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <ul className="sr-only">
            {severityData.map((d) => (
              <li key={d.severity}>
                {d.severity}: {d.count}
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Risk score trend (all projects, last 100 scans)">
          {trendData.length < 2 ? (
            <p className="py-16 text-center text-sm text-slate-500">A trend needs at least two scans.</p>
          ) : (
            <div className="h-56" aria-label="Risk trend chart">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={trendData} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="currentColor" strokeOpacity={0.15} vertical={false} />
                  <XAxis dataKey="label" tick={false} stroke="currentColor" />
                  <YAxis domain={[0, 100]} tick={{ fontSize: 12 }} stroke="currentColor" />
                  <Tooltip />
                  <Line type="monotone" dataKey="risk_score" name="Risk score" stroke="#2563eb" dot={{ r: 2 }} strokeWidth={2} isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </Card>
      </div>

      <div className="mt-4 grid gap-4">
        <Card title="Latest scan per project">
          <ScanTable scans={data.latest_per_project} />
        </Card>
        <Card title="Recent scans" actions={<TextLink to="/history">All scans</TextLink>}>
          <ScanTable scans={data.recent} />
        </Card>
      </div>
    </>
  );
}
