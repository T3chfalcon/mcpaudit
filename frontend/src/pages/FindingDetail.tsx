import type { ReactNode } from "react";
import { Link, useParams } from "react-router-dom";

import { AiPanel } from "../components/AiPanel";
import {
  CodeBlock,
  ConfidenceTag,
  CopyValue,
  ErrorState,
  ExternalLink,
  KeyValue,
  KindTag,
  Loading,
  Mono,
  Notice,
  PageHeader,
  Section,
  SeverityTag,
  TextLink,
} from "../components/ui";
import { api } from "../lib/api";
import { categoryLabel, categoryOf, formatStamp, locationText, safeHref, shortId } from "../lib/format";
import { useAsync } from "../lib/useAsync";

function Prose({ children }: { children: ReactNode }) {
  return <div className="max-w-3xl text-sm leading-6 text-fg-2 [overflow-wrap:anywhere]">{children}</div>;
}

export function FindingDetailPage() {
  const { scanId = "", findingId = "" } = useParams();
  const { data, error, loading, reload } = useAsync(() => api.finding(scanId, findingId), [scanId, findingId]);
  const crumbs = [
    { label: "Assessments", to: "/assessments" },
    { label: shortId(scanId), to: `/assessments/${encodeURIComponent(scanId)}` },
  ];

  if (loading && !data)
    return (
      <>
        <PageHeader crumbs={crumbs} title="Finding" />
        <Loading />
      </>
    );
  if (error)
    return (
      <>
        <PageHeader crumbs={crumbs} title="Finding" />
        <ErrorState error={error} onRetry={reload} />
      </>
    );
  if (!data) return null;
  const { finding: f, rule } = data;
  const refs = f.references.map((r) => ({ r, href: safeHref(r) }));
  const location = locationText(f.location);
  const context = Object.entries(f.evidence.context);

  return (
    <>
      <PageHeader
        crumbs={[...crumbs, { label: f.rule_id }]}
        title={f.title}
        meta={
          <>
            <SeverityTag severity={f.severity} />
            <KindTag kind={f.kind} />
            <ConfidenceTag confidence={f.confidence} />
            <Link to={`/rules/${f.rule_id}`} className="font-mono text-xs text-accent hover:underline">
              {f.rule_id}
            </Link>
            <CopyValue value={f.id} label="finding ID" />
          </>
        }
      />

      {(f.kind === "indicator" || f.suppressed) && (
        <div className="mb-6 space-y-2">
          {f.kind === "indicator" && (
            <Notice tone="warn" title="Heuristic indicator">
              It points at text or configuration worth reviewing and requires manual validation; it is not proof of malicious behaviour.
            </Notice>
          )}
          {f.suppressed && (
            <Notice title="Suppressed by baseline">
              {f.suppressed.justification}
              {f.suppressed.expires && <> · expires <Mono>{f.suppressed.expires}</Mono></>}
            </Notice>
          )}
        </div>
      )}

      <div className="grid gap-x-10 gap-y-8 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 space-y-8">
          <Section title="Evidence" description="Secrets are masked. Control characters are shown as \u{XXXX}.">
            <div className="space-y-3">
              <p className="text-sm text-fg [overflow-wrap:anywhere]">{f.evidence.summary}</p>
              <KeyValue
                items={[
                  ["Location", <CopyValue key="l" value={location} label="location" />],
                  ...(f.location.pointer ? ([["JSON pointer", <CopyValue key="p" value={f.location.pointer} label="JSON pointer" />]] as [ReactNode, ReactNode][]) : []),
                  ["Affected", <span key="a"><span className="text-muted">{f.affected.type}</span> {f.affected.name}</span>],
                  ...context.map(([k, v]) => [k, <Mono key={k}>{v}</Mono>] as [ReactNode, ReactNode]),
                ]}
              />
              {f.evidence.matched && <CodeBlock label="Matched value">{f.evidence.matched}</CodeBlock>}
              {f.evidence.snippet && <CodeBlock label="Context">{f.evidence.snippet}</CodeBlock>}
            </div>
          </Section>

          <Section title="Explanation">
            <Prose>{f.description}</Prose>
          </Section>

          <Section title="Potential impact">
            <Prose>{f.impact}</Prose>
          </Section>

          <Section title="Severity rationale" description="Severity is assigned by the rule, never by AI.">
            <ul className="max-w-3xl list-disc space-y-1 pl-5 text-sm text-fg-2 marker:text-faint">
              {f.severity_rationale.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </Section>

          <Section title="Remediation">
            <Prose>{f.remediation}</Prose>
          </Section>

          <AiPanel scanId={scanId} findingId={f.id} />
        </div>

        <aside className="min-w-0 space-y-8" aria-label="Rule and references">
          <Section title="Details">
            <KeyValue
              labelWidth="7rem"
              items={[
                ["Rule", <TextLink key="r" to={`/rules/${f.rule_id}`} className="font-mono text-xs">{f.rule_id}</TextLink>],
                ["Category", categoryLabel(categoryOf(f.rule_id))],
                ["Confidence", f.confidence],
                ["Detected", <Mono key="d">{formatStamp(f.detected_at)}</Mono>],
                ["Assessment", <TextLink key="s" to={`/assessments/${encodeURIComponent(scanId)}`} className="font-mono text-xs">{shortId(scanId)}</TextLink>],
              ]}
            />
          </Section>

          {rule && (
            <Section title="How the rule detects this">
              <div className="space-y-3 text-sm text-fg-2">
                <p className="[overflow-wrap:anywhere]">{rule.detection_logic}</p>
                <div>
                  <h3 className="mb-0.5 text-xs font-medium text-fg">Detection limitations</h3>
                  <p className="[overflow-wrap:anywhere]">{rule.limitations}</p>
                </div>
              </div>
            </Section>
          )}

          <Section title="References">
            {f.cwe.length === 0 && refs.length === 0 ? (
              <p className="text-sm text-muted">None.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {f.cwe.map((c) => (
                  <li key={c}>
                    <Mono>{c}</Mono>
                  </li>
                ))}
                {refs.map(({ r, href }) => (
                  <li key={r}>{href ? <ExternalLink href={href}>{r}</ExternalLink> : <span className="[overflow-wrap:anywhere] text-fg-2">{r}</span>}</li>
                ))}
              </ul>
            )}
          </Section>
        </aside>
      </div>
    </>
  );
}
