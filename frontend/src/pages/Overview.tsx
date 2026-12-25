import { ArrowRight, Plus } from "lucide-react";
import { Link } from "react-router-dom";

import { AssessmentTable, Coverage } from "../components/AssessmentTable";
import { FindingRows } from "../components/FindingRows";
import {
  CodeBlock,
  EmptyState,
  ErrorState,
  LinkButton,
  Loading,
  Mono,
  Notice,
  PageHeader,
  Panel,
  Section,
  SeverityBar,
  TextLink,
  cx,
} from "../components/ui";
import { api } from "../lib/api";
import { formatRelative, formatStamp, totalCounts } from "../lib/format";
import { dbState, useStatus } from "../lib/status";
import type { Overview } from "../lib/types";
import { useAsync } from "../lib/useAsync";

function DbStatus() {
  const { data, error } = useStatus();
  const state = dbState(data);
  if (error) return <Notice tone="danger" title="Server status unavailable">{error.message}</Notice>;
  if (state === "unknown") return <Loading rows={2} label="Loading database status…" />;
  if (state === "missing")
    return (
      <Notice tone="warn" title="Vulnerability database not installed">
        Known-vulnerability checks (MCP-DEP-001) are reported as <strong>skipped</strong> in every assessment until it is installed. On the server:{" "}
        <code className="text-xs">mcpaudit db download</code>.
      </Notice>
    );
  const v = data!.vulndb;
  return (
    <Notice tone={state === "stale" ? "warn" : "ok"} title={state === "stale" ? "Vulnerability database is stale" : "Vulnerability database current"}>
      <span className="block truncate font-mono text-xs" title={v.source}>
        {v.source}
      </span>
      Snapshot <span className="font-mono text-xs">{formatStamp(v.snapshot_at)}</span> ({formatRelative(v.snapshot_at)})
      {state === "stale" && <> — older than 7 days. Refresh with <code className="text-xs">mcpaudit db download</code>.</>}
    </Notice>
  );
}

/** Assessments per day over the last 14 days, from the stored trend (last 100 scans). */
function Activity({ data }: { data: Overview }) {
  const days: { key: string; label: string; count: number }[] = [];
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  for (let i = 13; i >= 0; i--) {
    const d = new Date(today);
    d.setDate(d.getDate() - i);
    days.push({ key: d.toDateString(), label: d.toLocaleDateString(undefined, { month: "short", day: "numeric" }), count: 0 });
  }
  for (const p of data.trend) {
    const k = new Date(p.finished_at);
    k.setHours(0, 0, 0, 0);
    const day = days.find((d) => d.key === k.toDateString());
    if (day) day.count += 1;
  }
  const max = Math.max(1, ...days.map((d) => d.count));
  const total = days.reduce((s, d) => s + d.count, 0);
  return (
    <div>
      <div role="img" aria-label={`${total} assessments in the last 14 days`} className="flex h-16 items-end gap-1">
        {days.map((d) => (
          <div key={d.key} className="flex h-full flex-1 flex-col justify-end" title={`${d.label}: ${d.count}`}>
            <div className={cx("rounded-[1px]", d.count ? "bg-accent" : "bg-line")} style={{ height: d.count ? `${Math.max(12, (d.count / max) * 100)}%` : 2 }} />
          </div>
        ))}
      </div>
      <div className="mt-1.5 flex justify-between font-mono text-2xs text-faint">
        <span>{days[0]?.label}</span>
        <span>Today</span>
      </div>
      <p className="mt-2 text-xs text-muted">
        {total} assessment{total === 1 ? "" : "s"} in the last 14 days
        {data.total_scans > data.trend.length && ` (counted from the latest ${data.trend.length})`}.
      </p>
    </div>
  );
}

function ToolChanges() {
  const { data, error, loading } = useAsync(() => api.findings({ scope: "all", rule_id: "MCP-TOOL-010", sort: "newest", limit: 6 }), []);
  if (loading && !data) return <Loading rows={2} />;
  if (error) return <p className="text-sm text-muted">Could not load: {error.message}</p>;
  if (!data || data.total === 0)
    return <p className="text-sm text-muted">No tool definition has changed between assessments of the same project (MCP-TOOL-010).</p>;
  return (
    <ul className="divide-y divide-line">
      {data.findings.map((f) => (
        <li key={`${f.scan_id}-${f.finding_id}`} className="py-2 first:pt-0">
          <Link className="text-sm text-fg hover:text-accent hover:underline" to={`/assessments/${encodeURIComponent(f.scan_id)}/findings/${encodeURIComponent(f.finding_id)}`}>
            {f.affected_name}
          </Link>
          <div className="text-xs text-muted">
            {f.project_id} · <Mono>{formatStamp(f.finished_at)}</Mono>
          </div>
        </li>
      ))}
      {data.total > data.findings.length && (
        <li className="pt-2 text-xs">
          <TextLink to="/findings?rule=MCP-TOOL-010&scope=all">All {data.total} changes</TextLink>
        </li>
      )}
    </ul>
  );
}

function TopFindings() {
  const { data, error, loading, reload } = useAsync(() => api.findings({ scope: "latest", sort: "severity", limit: 8 }), []);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (!data || data.total === 0)
    return (
      <Panel padded>
        <p className="text-sm text-muted">No open results in the latest assessment of any project. Check coverage below before reading this as clean.</p>
      </Panel>
    );
  return (
    <Panel>
      <FindingRows rows={data.findings} label="Highest-severity open results" showProject compact />
      <div className="flex items-center justify-between border-t border-line px-3 py-2 text-xs text-muted">
        <span>
          {data.findings.length} of {data.total} open results
        </span>
        <TextLink to="/findings">View all findings</TextLink>
      </div>
    </Panel>
  );
}

export function OverviewPage() {
  const { data, error, loading, reload } = useAsync(() => api.overview(), []);

  const header = (
    <PageHeader
      title="Overview"
      meta={data && data.total_scans > 0 ? <span>{data.total_scans} stored assessments · {data.total_projects} projects</span> : undefined}
      actions={
        <LinkButton to="/new" variant="primary" icon={Plus}>
          New assessment
        </LinkButton>
      }
    />
  );

  if (loading && !data) return <>{header}<Loading /></>;
  if (error) return <>{header}<ErrorState error={error} onRetry={reload} /></>;
  if (!data) return null;

  if (data.total_scans === 0) {
    return (
      <>
        {header}
        <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_340px]">
          <div className="space-y-5">
            <EmptyState
              title="No assessments yet"
              action={
                <LinkButton to="/new" variant="primary" icon={ArrowRight}>
                  Start an assessment
                </LinkButton>
              }
            >
              Upload MCP client configurations, tool catalogs or dependency manifests, or run the CLI against a project. Everything on this page is
              computed from stored assessments only.
            </EmptyState>
            <Section title="From a terminal" description="CLI scans appear here when the CLI and this server share a data directory.">
              <CodeBlock label="Shell">{"mcpaudit scan ~/.claude.json\nmcpaudit scan /path/to/project"}</CodeBlock>
            </Section>
          </div>
          <Section title="Vulnerability data">
            <DbStatus />
          </Section>
        </div>
      </>
    );
  }

  const open = data.open_findings_latest;
  const gaps = data.recent.filter((s) => s.checks_error > 0 || s.checks_skipped > 0);

  return (
    <>
      {header}
      <div className="grid gap-x-8 gap-y-8 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-8">
          <Section title="Open results" description={`Latest assessment of each project, suppressed results excluded · ${totalCounts(open)} total`}>
            <SeverityBar counts={open} label="Open results by severity" />
          </Section>

          <Section title="Highest-severity open results" actions={<TextLink to="/findings" className="text-xs">All findings</TextLink>}>
            <TopFindings />
          </Section>

          <Section title="Projects" description="Most recent assessment per project">
            <Panel>
              <AssessmentTable scans={data.latest_per_project} label="Latest assessment per project" compact />
            </Panel>
          </Section>

          <Section title="Recent assessments" actions={<TextLink to="/assessments" className="text-xs">All assessments</TextLink>}>
            <Panel>
              <AssessmentTable scans={data.recent} label="Recent assessments" />
            </Panel>
          </Section>
        </div>

        <aside className="min-w-0 space-y-8" aria-label="Status">
          <Section title="Vulnerability data">
            <DbStatus />
          </Section>
          <Section title="Coverage gaps" description="Recent assessments with checks that were skipped or not performed">
            {gaps.length === 0 ? (
              <p className="text-sm text-muted">Every recent assessment ran all applicable checks.</p>
            ) : (
              <ul className="divide-y divide-line">
                {gaps.map((s) => (
                  <li key={s.scan_id} className="py-2 first:pt-0">
                    <Link className="text-sm text-fg hover:text-accent hover:underline" to={`/assessments/${encodeURIComponent(s.scan_id)}#coverage`}>
                      {s.project_id}
                    </Link>
                    <div className="flex flex-wrap items-center gap-x-2 text-xs text-muted">
                      <Mono>{formatStamp(s.finished_at)}</Mono>
                      <Coverage skipped={s.checks_skipped} errors={s.checks_error} />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Section>
          <Section title="Tool-definition changes" description="MCP-TOOL-010 results, newest first">
            <ToolChanges />
          </Section>
          <Section title="Assessment activity">
            <Activity data={data} />
          </Section>
        </aside>
      </div>
    </>
  );
}
