import { ChevronRight, Download, GitCompareArrows, Search, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";

import { AiPanel } from "../components/AiPanel";
import { findingHref } from "../components/FindingRows";
import {
  Button,
  CHECK_STATUS_LABEL,
  CheckStatusTag,
  ConfidenceTag,
  CopyValue,
  EmptyState,
  ErrorState,
  Input,
  KeyValue,
  KindTag,
  LinkButton,
  Loading,
  Mono,
  Notice,
  PageHeader,
  Panel,
  Section,
  Segmented,
  Select,
  SeverityBar,
  SeverityTag,
  TableScroll,
  cx,
  useConfirm,
} from "../components/ui";
import { api, downloadReport, type ReportFormat } from "../lib/api";
import { SEVERITIES, SEVERITY_RANK, formatStamp, locationText } from "../lib/format";
import type { CheckStatus, ScanResult } from "../lib/types";
import { useAsync } from "../lib/useAsync";

const STATUS_ORDER: CheckStatus[] = ["error", "skipped", "failed", "passed", "not_applicable"];

interface CheckGroup {
  rule: string;
  status: CheckStatus;
  reason: string;
  targets: number;
}

function groupChecks(result: ScanResult): CheckGroup[] {
  const groups = new Map<string, CheckGroup>();
  for (const c of result.checks) {
    const key = `${c.status}|${c.rule_id}|${c.reason ?? ""}`;
    const g = groups.get(key) ?? { rule: c.rule_id, status: c.status, reason: c.reason ?? "", targets: 0 };
    g.targets += 1;
    groups.set(key, g);
  }
  return [...groups.values()].sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) || a.rule.localeCompare(b.rule));
}

function duration(a: string, b: string): string {
  const ms = new Date(b).getTime() - new Date(a).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  return ms < 1000 ? "under 1 s" : `${(ms / 1000).toFixed(1)} s`;
}

/** A column of the summary strip. */
function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 px-4 py-3">
      <div className="text-2xs font-medium uppercase tracking-wide text-muted">{label}</div>
      <div className="mt-1.5">{children}</div>
    </div>
  );
}

function Count({ n, label, tone }: { n: number; label: string; tone?: "warn" | "danger" | "muted" }) {
  return (
    <div className="flex items-baseline justify-between gap-3 text-sm">
      <span className="text-fg-2">{label}</span>
      <span className={cx("tabular-nums", n === 0 ? "text-muted" : tone === "danger" ? "font-semibold text-danger" : tone === "warn" ? "font-semibold text-warn" : "font-medium text-fg")}>{n}</span>
    </div>
  );
}

function CheckTable({ groups }: { groups: CheckGroup[] }) {
  return (
    <TableScroll label="Checks">
      <table className="table">
        <thead>
          <tr>
            <th>Rule</th>
            <th>Status</th>
            <th className="num">Targets</th>
            <th>Reason</th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => (
            <tr key={`${g.status}-${g.rule}-${g.reason}`}>
              <td className="whitespace-nowrap">
                <Link to={`/rules/${g.rule}`} className="font-mono text-xs text-accent hover:underline">
                  {g.rule}
                </Link>
              </td>
              <td className="whitespace-nowrap">
                <CheckStatusTag status={g.status} />
              </td>
              <td className="num font-mono text-xs">{g.targets}</td>
              <td className="text-fg-2">{g.reason || <span className="text-faint">—</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  );
}

const ANCHORS = [
  { id: "results", label: "Results" },
  { id: "coverage", label: "Coverage" },
  { id: "inputs", label: "Inputs" },
  { id: "limitations", label: "Limitations" },
];

export function AssessmentPage() {
  const { scanId = "" } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const { data, error, loading, reload } = useAsync(() => api.scan(scanId), [scanId]);
  const [severity, setSeverity] = useState("all");
  const [kind, setKind] = useState<"all" | "finding" | "indicator" | "observation">("all");
  const [text, setText] = useState("");
  const [showSuppressed, setShowSuppressed] = useState(true);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<Error>();
  const [dialog, confirm] = useConfirm();
  const navState = location.state as { unsupported?: unknown } | null;
  const unsupported = Array.isArray(navState?.unsupported) ? navState.unsupported.filter((x): x is string => typeof x === "string") : [];

  useEffect(() => {
    if (data && location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
  }, [data, location.hash]);

  const findings = useMemo(() => {
    if (!data) return [];
    const q = text.trim().toLowerCase();
    return data.findings
      .filter((f) => severity === "all" || f.severity === severity)
      .filter((f) => kind === "all" || f.kind === kind)
      .filter((f) => showSuppressed || !f.suppressed)
      .filter((f) => !q || [f.rule_id, f.title, f.affected.name, f.location.file, f.evidence.summary].some((v) => v.toLowerCase().includes(q)))
      .sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || a.rule_id.localeCompare(b.rule_id));
  }, [data, severity, kind, text, showSuppressed]);

  const crumbs = [{ label: "Assessments", to: "/assessments" }];
  if (loading && !data)
    return (
      <>
        <PageHeader crumbs={crumbs} title="Assessment" />
        <Loading />
      </>
    );
  if (error)
    return (
      <>
        <PageHeader crumbs={crumbs} title="Assessment" />
        <ErrorState error={error} onRetry={reload} title={error.message.includes("not found") ? "Assessment not found" : undefined} />
      </>
    );
  if (!data) return null;

  const counts: Record<CheckStatus, number> = { passed: 0, failed: 0, skipped: 0, error: 0, not_applicable: 0 };
  data.checks.forEach((c) => (counts[c.status] += 1));
  const groups = groupChecks(data);
  const gaps = groups.filter((g) => g.status === "skipped" || g.status === "error");
  const performed = groups.filter((g) => g.status !== "skipped" && g.status !== "error");
  const problems = data.diagnostics.filter((d) => d.code !== "skip.symlink");
  const vulndb = data.vulndb;
  const byKind = data.summary.counts_by_kind;
  const inv = data.inventory;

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
  const remove = async () => {
    const ok = await confirm({
      title: "Delete this assessment?",
      body: (
        <>
          <p>
            The stored result of <strong>{data.project_id}</strong> (<span className="font-mono text-xs">{data.scan_id}</span>), its findings index,
            tool-definition snapshot and AI explanations are deleted. This cannot be undone.
          </p>
          <p className="mt-2">Later assessments of this project lose this scan as a comparison point for MCP-TOOL-010.</p>
        </>
      ),
      confirmLabel: "Delete assessment",
    });
    if (!ok) return;
    void act(async () => {
      await api.deleteScan(data.scan_id);
      navigate("/assessments");
    });
  };

  return (
    <>
      {dialog}
      <PageHeader
        crumbs={[...crumbs, { label: data.project_id, to: `/assessments?project=${encodeURIComponent(data.project_id)}` }]}
        title={data.project_id}
        meta={
          <>
            <CopyValue value={data.scan_id} label="assessment ID" />
            <Mono>{formatStamp(data.finished_at)}</Mono>
            <span>{duration(data.started_at, data.finished_at)}</span>
            <span>{data.mode} analysis</span>
            <span>
              MCPAudit <Mono>{data.scanner_version}</Mono>
            </span>
          </>
        }
        actions={
          <>
            <LinkButton to={`/compare?project=${encodeURIComponent(data.project_id)}&head=${encodeURIComponent(data.scan_id)}`} icon={GitCompareArrows}>
              Compare
            </LinkButton>
            <div role="group" aria-label="Export report" className="inline-flex items-center">
              <span className="mr-1.5 inline-flex items-center gap-1 text-xs text-muted">
                <Download size={14} aria-hidden /> Export
              </span>
              {(["html", "markdown", "json", "sarif"] as ReportFormat[]).map((f, i) => (
                <Button
                  key={f}
                  size="sm"
                  onClick={() => exportAs(f)}
                  disabled={busy}
                  aria-label={`Export ${f === "markdown" ? "Markdown" : f.toUpperCase()}`}
                  className={cx(i > 0 && "-ml-px", i === 0 ? "rounded-r-none" : i === 3 ? "rounded-l-none" : "rounded-none")}
                >
                  {f === "markdown" ? "MD" : f.toUpperCase()}
                </Button>
              ))}
            </div>
            <Button variant="danger" icon={Trash2} onClick={() => void remove()} disabled={busy}>
              Delete
            </Button>
          </>
        }
      />
      {actionError && (
        <div className="mb-6">
          <ErrorState error={actionError} title="The action failed" />
        </div>
      )}

      {/* Summary strip */}
      <Panel className="mb-4">
        <div className="grid divide-y divide-line sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-5 lg:divide-x">
          <Fact label="Overall result">
            <div className="flex items-center gap-2">
              <SeverityTag severity={data.summary.risk_rating} />
              <span className="text-lg font-semibold tabular-nums text-fg">{data.summary.risk_score}</span>
              <span className="text-xs text-muted">/ 100</span>
            </div>
            <p className="mt-1 text-xs text-muted">
              Risk score <Mono>{data.summary.scoring_version}</Mono>
            </p>
          </Fact>
          <Fact label="Results">
            <Count n={byKind.finding ?? 0} label="Findings" />
            <Count n={byKind.indicator ?? 0} label="Indicators" />
            <Count n={byKind.observation ?? 0} label="Observations" />
            <Count n={data.summary.suppressed} label="Suppressed" tone="muted" />
          </Fact>
          <Fact label="Checks">
            <Count n={counts.passed} label="Passed" />
            <Count n={counts.failed} label="Produced results" />
            <Count n={counts.skipped} label="Skipped" tone="warn" />
            <Count n={counts.error} label="Not performed" tone="danger" />
          </Fact>
          <Fact label="Inspected">
            <Count n={inv.files_parsed} label={`Files parsed (of ${inv.files_examined})`} />
            <Count n={inv.servers.length} label="MCP servers" />
            <Count n={inv.tools} label="Tools" />
            <Count n={inv.dependency_manifests} label="Manifests" />
          </Fact>
          <Fact label="Vulnerability data">
            {!vulndb?.available ? (
              <p className="text-sm font-medium text-warn">Not installed</p>
            ) : (
              <>
                <p className={cx("text-sm font-medium", vulndb.stale ? "text-warn" : "text-ok")}>{vulndb.stale ? "Stale" : "Current"}</p>
                <Mono className="text-muted">{formatStamp(vulndb.snapshot_at)}</Mono>
              </>
            )}
            <p className="mt-1 text-xs text-muted">At the time of this assessment</p>
          </Fact>
        </div>
        <div className="border-t border-line px-4 py-3">
          <SeverityBar counts={data.summary.counts} label="Results by severity" />
        </div>
      </Panel>

      <div className="mb-8 space-y-2">
        {(counts.skipped > 0 || counts.error > 0) && (
          <Notice
            tone={counts.error > 0 ? "danger" : "warn"}
            title="Incomplete assessment"
            action={
              <a href="#coverage" onClick={(e) => { e.preventDefault(); document.getElementById("coverage")?.scrollIntoView(); }} className="text-xs font-medium text-accent hover:underline">
                Review coverage
              </a>
            }
          >
            {counts.error > 0 && <>{counts.error} check{counts.error === 1 ? "" : "s"} could not be performed. </>}
            {counts.skipped > 0 && <>{counts.skipped} check{counts.skipped === 1 ? " was" : "s were"} skipped. </>}
            Skipped and unperformed checks are never counted as passed.
            {!vulndb?.available && <> Known-vulnerability checks: vulnerability database not installed.</>}
          </Notice>
        )}
        {unsupported.length > 0 && (
          <Notice tone="warn" title={`${unsupported.length} uploaded file${unsupported.length === 1 ? " was" : "s were"} not analysed`}>
            Unsupported file type: <span className="font-mono text-xs">{unsupported.join(", ")}</span>. Only .json, .jsonc, .toml and requirements*.txt files are
            assessed.
          </Notice>
        )}
        {data.findings.length === 0 && counts.skipped === 0 && counts.error === 0 && (
          <Notice tone="ok" title="No results">
            Every applicable check ran and none produced a result. This covers configuration and metadata only; see Limitations.
          </Notice>
        )}
        {data.compared_with && (
          <p className="text-xs text-muted">
            Tool definitions were compared with the previous assessment of this project,{" "}
            <Link to={`/assessments/${encodeURIComponent(data.compared_with)}`} className="font-mono text-accent hover:underline">
              {data.compared_with}
            </Link>
            .
          </p>
        )}
      </div>

      <div className="grid gap-x-10 xl:grid-cols-[minmax(0,1fr)_160px]">
        <div className="min-w-0 space-y-10">
          <Section
            id="results"
            title={`Results (${findings.length} of ${data.findings.length})`}
            description="Findings are confirmed conditions; indicators are heuristic and need manual validation; observations are informational."
          >
            {data.findings.length === 0 ? (
              <EmptyState title="No results">Review coverage and limitations before treating this as a clean result.</EmptyState>
            ) : (
              <Panel>
                <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
                  <Segmented
                    label="Kind filter"
                    value={kind}
                    onChange={setKind}
                    options={[
                      { value: "all", label: "All" },
                      { value: "finding", label: `Findings ${byKind.finding ?? 0}` },
                      { value: "indicator", label: `Indicators ${byKind.indicator ?? 0}` },
                      { value: "observation", label: `Observations ${byKind.observation ?? 0}` },
                    ]}
                  />
                  <Select aria-label="Severity filter" value={severity} onChange={(e) => setSeverity(e.target.value)} className="w-36">
                    <option value="all">All severities</option>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </Select>
                  <div className="relative min-w-48 flex-1">
                    <Search size={14} aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-faint" />
                    <Input aria-label="Search results" placeholder="Rule, title, server, file, evidence" value={text} onChange={(e) => setText(e.target.value)} className="pl-8" />
                  </div>
                  {data.summary.suppressed > 0 && (
                    <label className="flex items-center gap-1.5 text-xs text-fg-2">
                      <input type="checkbox" checked={showSuppressed} onChange={(e) => setShowSuppressed(e.target.checked)} className="size-3.5" />
                      Show suppressed
                    </label>
                  )}
                </div>
                {findings.length === 0 ? (
                  <p className="px-3 py-6 text-center text-sm text-muted">No results match the filters.</p>
                ) : (
                  <TableScroll label="Results">
                    <table className="table">
                      <thead>
                        <tr>
                          <th className="w-24">Severity</th>
                          <th>Result</th>
                          <th>Affected</th>
                          <th>Location</th>
                          <th>Type</th>
                          <th className="w-6">
                            <span className="sr-only">Open</span>
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {findings.map((f) => (
                          <tr key={f.id} className={cx("row-link", f.suppressed && "opacity-60")}>
                            <td className="whitespace-nowrap">
                              <SeverityTag severity={f.severity} />
                            </td>
                            <td className="min-w-72">
                              <Link className="font-medium text-fg hover:text-accent hover:underline" to={findingHref(data.scan_id, f.id)}>
                                {f.title}
                              </Link>
                              <div className="mt-0.5 text-xs text-muted [overflow-wrap:anywhere]">{f.evidence.summary}</div>
                              <div className="mt-0.5 flex flex-wrap gap-x-2 text-muted">
                                <Mono>{f.rule_id}</Mono>
                                {f.suppressed && <span className="text-xs">· suppressed: {f.suppressed.justification}</span>}
                              </div>
                            </td>
                            <td className="max-w-48">
                              <span className="text-xs text-muted">{f.affected.type}</span>
                              <div className="break-words text-fg-2">{f.affected.name}</div>
                            </td>
                            <td className="max-w-56 whitespace-nowrap">
                              <Mono className="block truncate text-fg-2" title={locationText(f.location)}>
                                {locationText(f.location)}
                              </Mono>
                            </td>
                            <td className="whitespace-nowrap">
                              <div className="flex flex-col items-start gap-1">
                                <KindTag kind={f.kind} />
                                <ConfidenceTag confidence={f.confidence} />
                              </div>
                            </td>
                            <td>
                              <Link to={findingHref(data.scan_id, f.id)} aria-label={`Open ${f.title}`} className="text-faint hover:text-accent">
                                <ChevronRight size={16} aria-hidden />
                              </Link>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </TableScroll>
                )}
              </Panel>
            )}
          </Section>

          <Section id="coverage" title="Coverage" description={`${data.rules_executed.length} rules executed against ${data.checks.length} targets. What MCPAudit checked, and what it did not.`}>
            <div className="space-y-5">
              {gaps.length > 0 ? (
                <div>
                  <h3 className="mb-2 text-xs font-medium text-fg-2">Skipped or not performed ({counts.skipped + counts.error})</h3>
                  <Panel>
                    <CheckTable groups={gaps} />
                  </Panel>
                </div>
              ) : (
                <p className="text-sm text-muted">No check was skipped and every applicable check could be performed.</p>
              )}
              <details className="group">
                <summary className="flex cursor-pointer list-none items-center gap-1.5 text-xs font-medium text-fg-2 hover:text-fg">
                  <ChevronRight size={14} aria-hidden className="transition-transform group-open:rotate-90" />
                  Checks performed ({performed.reduce((s, g) => s + g.targets, 0)}): {counts.passed} {CHECK_STATUS_LABEL.passed.toLowerCase()}, {counts.failed}{" "}
                  {CHECK_STATUS_LABEL.failed.toLowerCase()}, {counts.not_applicable} {CHECK_STATUS_LABEL.not_applicable.toLowerCase()}
                </summary>
                <div className="mt-2">
                  <Panel>
                    <CheckTable groups={performed} />
                  </Panel>
                </div>
              </details>
            </div>
          </Section>

          <Section id="inputs" title="Inputs" description="What was read, what was recognised, and what could not be used.">
            <div className="space-y-6">
              <KeyValue
                labelWidth="12rem"
                items={[
                  ["Files examined", <Mono key="e">{inv.files_examined}</Mono>],
                  ["Files parsed", <Mono key="p">{inv.files_parsed}</Mono>],
                  ["Tool catalogs · tools", <Mono key="t">{`${inv.tool_catalogs} · ${inv.tools}`}</Mono>],
                  ["Dependency manifests", <Mono key="m">{inv.dependency_manifests}</Mono>],
                  ["OAuth metadata documents", <Mono key="o">{inv.oauth_documents}</Mono>],
                  ["Rule set", <Mono key="r">{data.ruleset_version}</Mono>],
                ]}
              />
              <div>
                <h3 className="mb-2 text-xs font-medium text-fg-2">MCP servers recognised ({inv.servers.length})</h3>
                {inv.servers.length === 0 ? (
                  <p className="text-sm text-muted">No MCP server definitions were found in the inputs.</p>
                ) : (
                  <Panel>
                    <TableScroll label="MCP servers">
                      <table className="table">
                        <thead>
                          <tr>
                            <th>Server</th>
                            <th>Transport</th>
                            <th>Client format</th>
                            <th>Defined in</th>
                          </tr>
                        </thead>
                        <tbody>
                          {inv.servers.map((s) => (
                            <tr key={`${s.location.file}${s.location.pointer}`}>
                              <td className="font-medium text-fg [overflow-wrap:anywhere]">{s.name}</td>
                              <td>
                                <Mono>{s.transport}</Mono>
                              </td>
                              <td>
                                <Mono>{s.client_format}</Mono>
                              </td>
                              <td>
                                <Mono className="text-fg-2">{locationText(s.location)}</Mono>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </TableScroll>
                  </Panel>
                )}
              </div>
              <div>
                <h3 className="mb-2 text-xs font-medium text-fg-2">Input issues ({problems.length + inv.unrecognised_files.length})</h3>
                {problems.length === 0 && inv.unrecognised_files.length === 0 ? (
                  <p className="text-sm text-muted">Every input was read and recognised.</p>
                ) : (
                  <Panel>
                    <TableScroll label="Input issues">
                      <table className="table">
                        <thead>
                          <tr>
                            <th>Code</th>
                            <th>File</th>
                            <th>Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {problems.map((d, i) => (
                            <tr key={`${d.code}-${d.file}-${i}`}>
                              <td className="whitespace-nowrap">
                                <Mono className="text-warn">{d.code}</Mono>
                              </td>
                              <td>
                                <Mono>{d.file ?? "—"}</Mono>
                              </td>
                              <td className="text-fg-2 [overflow-wrap:anywhere]">{d.message}</td>
                            </tr>
                          ))}
                          {inv.unrecognised_files.map((f) => (
                            <tr key={`u-${f}`}>
                              <td>
                                <Mono className="text-muted">unrecognised</Mono>
                              </td>
                              <td>
                                <Mono>{f}</Mono>
                              </td>
                              <td className="text-fg-2">Parsed, but contains no supported MCP structure.</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </TableScroll>
                  </Panel>
                )}
                {inv.unrecognised_count > inv.unrecognised_files.length && (
                  <p className="mt-1 text-xs text-muted">{inv.unrecognised_count - inv.unrecognised_files.length} more unrecognised files not listed.</p>
                )}
              </div>
            </div>
          </Section>

          <Section id="limitations" title="Limitations" description="Apply to this assessment regardless of its result.">
            <ul className="max-w-3xl list-disc space-y-1.5 pl-5 text-sm text-fg-2 marker:text-faint">
              {data.limitations.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </Section>

          <AiPanel scanId={data.scan_id} />
        </div>

        <nav aria-label="On this page" className="hidden xl:block">
          <div className="sticky top-7">
            <div className="mb-2 text-2xs font-medium uppercase tracking-wide text-faint">On this page</div>
            <ul className="space-y-1 border-l border-line">
              {ANCHORS.map((a) => (
                <li key={a.id}>
                  <a
                    href={`#${a.id}`}
                    onClick={(e) => {
                      e.preventDefault();
                      document.getElementById(a.id)?.scrollIntoView({ behavior: "smooth" });
                    }}
                    className="-ml-px block border-l border-transparent pl-3 text-xs text-muted hover:border-fg hover:text-fg"
                  >
                    {a.label}
                  </a>
                </li>
              ))}
            </ul>
          </div>
        </nav>
      </div>
    </>
  );
}
