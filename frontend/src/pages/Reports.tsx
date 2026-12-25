import { useState } from "react";
import { useSearchParams } from "react-router-dom";

import { AssessmentTable } from "../components/AssessmentTable";
import { Button, CodeBlock, EmptyState, ErrorState, LinkButton, Loading, Mono, PageHeader, Pagination, Panel, Section } from "../components/ui";
import { api, downloadReport, type ReportFormat } from "../lib/api";
import { useAsync } from "../lib/useAsync";

const PAGE = 25;

const FORMATS: { id: ReportFormat; short: string; name: string; use: string }[] = [
  { id: "html", short: "HTML", name: "HTML", use: "Self-contained report for people: one file, no scripts, strict CSP." },
  { id: "markdown", short: "MD", name: "Markdown", use: "For pull requests, tickets and wikis." },
  { id: "json", short: "JSON", name: "JSON", use: "The complete redacted result; validates against the published report schema." },
  { id: "sarif", short: "SARIF", name: "SARIF 2.1.0", use: "For GitHub code scanning and other SARIF consumers. Stable fingerprints, suppressions included." },
];

export function ReportsPage() {
  const [params, setParams] = useSearchParams();
  const offset = Number(params.get("offset") ?? "0") || 0;
  const { data, error, loading, reload } = useAsync(() => api.scans({ limit: PAGE, offset }), [offset]);
  const [busy, setBusy] = useState<string>();
  const [message, setMessage] = useState<string>();
  const [failure, setFailure] = useState<Error>();

  const download = async (scanId: string, project: string, format: ReportFormat) => {
    setBusy(`${scanId}-${format}`);
    setMessage(undefined);
    setFailure(undefined);
    try {
      await downloadReport(scanId, format);
      setMessage(`${FORMATS.find((f) => f.id === format)?.name} report for ${project} downloaded.`);
    } catch (e) {
      setFailure(e instanceof Error ? e : new Error(String(e)));
    } finally {
      setBusy(undefined);
    }
  };

  return (
    <>
      <PageHeader crumbs={[{ label: "Results" }]} title="Reports" meta="Export any stored assessment. Reports are generated from the redacted result; secrets are masked in every format." />

      <div className="space-y-10">
        <div className="min-w-0 space-y-3">
          {message && <p role="status" className="text-sm text-ok">{message}</p>}
          {failure && <ErrorState error={failure} title="The report could not be downloaded" />}
          {loading && !data ? (
            <Loading rows={6} />
          ) : error ? (
            <ErrorState error={error} onRetry={reload} />
          ) : !data || data.total === 0 ? (
            <EmptyState title="No assessments to report on" action={<LinkButton to="/new">New assessment</LinkButton>} />
          ) : (
            <Panel>
              <AssessmentTable
                scans={data.scans}
                label="Assessments available for export"
                compact
                extra={{
                  header: "Export",
                  cell: (s) => (
                    <span className="inline-flex" role="group" aria-label={`Export ${s.project_id} ${s.scan_id}`}>
                      {FORMATS.map((f, i) => (
                        <Button
                          key={f.id}
                          size="sm"
                          busy={busy === `${s.scan_id}-${f.id}`}
                          disabled={busy !== undefined}
                          onClick={() => void download(s.scan_id, s.project_id, f.id)}
                          aria-label={`Download ${f.name} report for ${s.scan_id}`}
                          className={i === 0 ? "rounded-r-none" : i === FORMATS.length - 1 ? "-ml-px rounded-l-none" : "-ml-px rounded-none"}
                        >
                          {f.short}
                        </Button>
                      ))}
                    </span>
                  ),
                }}
              />
              <Pagination offset={offset} count={data.scans.length} total={data.total} pageSize={PAGE} onPage={(o) => setParams(o ? { offset: String(o) } : {})} />
            </Panel>
          )}
        </div>

        <aside className="grid min-w-0 gap-x-10 gap-y-8 lg:grid-cols-2" aria-label="Report formats">
          <Section title="Formats">
            <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
              {FORMATS.map((f) => (
                <div key={f.id}>
                  <dt className="font-medium text-fg">{f.name}</dt>
                  <dd className="text-fg-2">{f.use}</dd>
                </div>
              ))}
            </dl>
          </Section>
          <Section title="From the CLI" description="Re-render a stored assessment by ID.">
            <CodeBlock label="Shell">{"mcpaudit report <assessment-id> -f sarif -o mcpaudit.sarif"}</CodeBlock>
            <p className="mt-2 text-xs text-muted">
              Reproducible output: set <Mono>SOURCE_DATE_EPOCH</Mono> when scanning.
            </p>
          </Section>
        </aside>
      </div>
    </>
  );
}
