import { Link, useParams } from "react-router-dom";

import { AiPanel } from "../components/AiPanel";
import { Card, ErrorBox, ExternalLink, KindBadge, Loading, PageHeader, Pre, SeverityBadge } from "../components/ui";
import { api } from "../lib/api";
import { formatDate, locationText, safeHref } from "../lib/format";
import { useAsync } from "../lib/useAsync";

function Field({ label, children, stacked }: { label: string; children: React.ReactNode; stacked?: boolean }) {
  return (
    <div
      className={`grid gap-1 border-t border-slate-100 py-2 text-sm first:border-t-0 dark:border-slate-800 ${
        stacked ? "" : "md:grid-cols-[9rem_1fr]"
      }`}
    >
      <dt className="text-slate-500 dark:text-slate-400">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

export function FindingDetailPage() {
  const { scanId = "", findingId = "" } = useParams();
  const { data, error, loading, reload } = useAsync(() => api.finding(scanId, findingId), [scanId, findingId]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;
  const { finding: f, rule } = data;
  const refs = f.references.map((r) => ({ r, href: safeHref(r) }));

  return (
    <>
      <p className="mb-2 text-sm">
        <Link className="text-blue-700 hover:underline dark:text-blue-300" to={`/scans/${encodeURIComponent(scanId)}`}>
          ← Back to scan
        </Link>
      </p>
      <PageHeader
        title={f.title}
        subtitle={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} /> <KindBadge kind={f.kind} />
            <span>confidence {f.confidence}</span> ·
            <Link className="font-mono underline" to={`/rules/${f.rule_id}`}>{f.rule_id}</Link> ·
            <span className="font-mono">{f.id}</span>
          </span>
        }
      />
      {f.kind === "indicator" && (
        <div className="mb-4 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm dark:border-amber-800 dark:bg-amber-950">
          This is a heuristic <strong>indicator</strong>. It points at text or configuration worth reviewing and requires manual validation; it is
          not proof of malicious behaviour.
        </div>
      )}
      {f.suppressed && (
        <div className="mb-4 rounded-md border border-slate-300 bg-slate-100 p-3 text-sm dark:border-slate-700 dark:bg-slate-800">
          Suppressed by baseline: {f.suppressed.justification}
          {f.suppressed.expires && ` (expires ${f.suppressed.expires})`}
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card title="What was found">
            <dl>
              <Field label="Explanation">{f.description}</Field>
              <Field label="Affected component">
                {f.affected.type}: <span className="font-medium">{f.affected.name}</span>
              </Field>
              <Field label="Location">
                <span className="font-mono text-xs">{locationText(f.location)}</span>
                {f.location.pointer && <div className="font-mono text-xs text-slate-500">{f.location.pointer}</div>}
              </Field>
              <Field label="Evidence">{f.evidence.summary}</Field>
              {f.evidence.matched && (
                <Field label="Matched">
                  <code className="break-all font-mono text-xs">{f.evidence.matched}</code>
                </Field>
              )}
              {Object.entries(f.evidence.context).map(([k, v]) => (
                <Field key={k} label={k}>{v}</Field>
              ))}
              <Field label="Detected">{formatDate(f.detected_at)}</Field>
            </dl>
            {f.evidence.snippet && (
              <div className="mt-3">
                <div className="mb-1 text-xs text-slate-500">Context (secrets masked, control characters shown as \u{"{XXXX}"})</div>
                <Pre>{f.evidence.snippet}</Pre>
              </div>
            )}
          </Card>
          <Card title="Risk">
            <dl>
              <Field label="Impact">{f.impact}</Field>
              <Field label="Why this severity">
                <ul className="list-disc pl-4">
                  {f.severity_rationale.map((r) => <li key={r}>{r}</li>)}
                </ul>
              </Field>
            </dl>
          </Card>
          <Card title="Remediation">
            <p className="text-sm">{f.remediation}</p>
          </Card>
          <AiPanel scanId={scanId} findingId={f.id} />
        </div>
        <div className="space-y-4">
          {rule && (
            <Card title="How the rule works">
              <dl>
                <Field stacked label="Detection logic">{rule.detection_logic}</Field>
                <Field stacked label="Limitations">{rule.limitations}</Field>
              </dl>
            </Card>
          )}
          <Card title="References">
            <ul className="space-y-1 text-sm">
              {f.cwe.map((c) => <li key={c} className="font-mono text-xs">{c}</li>)}
              {refs.map(({ r, href }) => (
                <li key={r}>{href ? <ExternalLink href={href}>{r}</ExternalLink> : <span className="break-all">{r}</span>}</li>
              ))}
            </ul>
          </Card>
        </div>
      </div>
    </>
  );
}
