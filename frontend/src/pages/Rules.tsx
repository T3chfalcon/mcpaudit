import { ArrowLeft, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";

import {
  ConfidenceTag,
  EmptyState,
  ErrorState,
  ExternalLink,
  Input,
  KeyValue,
  KindTag,
  Loading,
  Mono,
  Notice,
  PageHeader,
  Panel,
  Section,
  Select,
  SeverityDot,
  SeverityTag,
  TableScroll,
  cx,
} from "../components/ui";
import { api } from "../lib/api";
import { CATEGORIES, categoryLabel, safeHref } from "../lib/format";
import type { Rule } from "../lib/types";
import { useAsync } from "../lib/useAsync";

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-t border-line pt-4">
      <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-muted">{title}</h3>
      <div className="max-w-3xl text-sm leading-6 text-fg-2 [overflow-wrap:anywhere]">{children}</div>
    </section>
  );
}

function RuleDetail({ ruleId }: { ruleId: string }) {
  const { data: r, error, loading, reload } = useAsync(() => api.rule(ruleId), [ruleId]);
  if (loading && !r) return <Loading rows={8} />;
  if (error) return <ErrorState error={error} onRetry={reload} title={error.message.includes("not found") ? `Rule ${ruleId} not found` : undefined} />;
  if (!r) return null;
  return (
    <article aria-labelledby="rule-title">
      <div className="mb-4">
        <Mono className="text-muted">{r.id}</Mono>
        <h2 id="rule-title" className="mt-0.5 text-lg font-semibold text-fg">
          {r.title}
        </h2>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <KindTag kind={r.kind} />
          <span className="inline-flex items-center gap-1.5 text-xs text-muted">
            default <SeverityTag severity={r.default_severity} />
          </span>
          <ConfidenceTag confidence={r.default_confidence} />
        </div>
      </div>
      {r.kind === "indicator" && (
        <div className="mb-4">
          <Notice tone="warn">Heuristic rule: its results are indicators that require manual validation.</Notice>
        </div>
      )}
      <KeyValue
        className="mb-5"
        labelWidth="8rem"
        items={[
          ["Category", <span key="c"><Mono>{r.category}</Mono> · {categoryLabel(r.category)}</span>],
          ["Applies to", r.applies_to.join(", ")],
          ["Transports", r.transports ? r.transports.join(", ") : "all"],
          ["Rule version", <Mono key="v">{r.version}</Mono>],
          ["CWE", r.cwe.length ? <Mono key="w">{r.cwe.join(", ")}</Mono> : "—"],
        ]}
      />
      <div className="space-y-4">
        <Block title="Rationale">{r.description}</Block>
        <Block title="Detection logic">{r.detection_logic}</Block>
        <Block title="Limitations and false positives">{r.limitations}</Block>
        <Block title="Impact">{r.impact}</Block>
        <Block title="Remediation">{r.remediation}</Block>
        {r.severity_modifiers.length > 0 && (
          <section className="border-t border-line pt-4">
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Severity modifiers</h3>
            <Panel>
              <TableScroll label="Severity modifiers">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Modifier</th>
                      <th>Severity</th>
                      <th>Condition</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.severity_modifiers.map((m) => (
                      <tr key={m.id}>
                        <td>
                          <Mono>{m.id}</Mono>
                        </td>
                        <td>
                          <SeverityTag severity={m.severity} />
                        </td>
                        <td className="text-fg-2">{m.description}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableScroll>
            </Panel>
          </section>
        )}
        <Block title="References">
          {r.references.length === 0 ? (
            "—"
          ) : (
            <ul className="space-y-1">
              {r.references.map((ref) => {
                const href = safeHref(ref);
                return <li key={ref}>{href ? <ExternalLink href={href}>{ref}</ExternalLink> : ref}</li>;
              })}
            </ul>
          )}
        </Block>
        <p className="border-t border-line pt-4 text-xs">
          <Link to={`/findings?rule=${encodeURIComponent(r.id)}&scope=all`} className="text-accent hover:underline">
            Stored results of {r.id}
          </Link>
        </p>
      </div>
    </article>
  );
}

export function RulesPage() {
  const { ruleId } = useParams();
  const { data, error, loading, reload } = useAsync(() => api.rules(), []);
  const [category, setCategory] = useState("all");
  const [kind, setKind] = useState("all");
  const [text, setText] = useState("");
  const detailRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (ruleId && window.innerWidth < 1024) detailRef.current?.scrollIntoView();
  }, [ruleId]);

  const rules = useMemo(() => {
    const q = text.trim().toLowerCase();
    return (data ?? [])
      .filter((r) => category === "all" || r.category === category)
      .filter((r) => kind === "all" || r.kind === kind)
      .filter((r) => !q || `${r.id} ${r.title} ${r.description} ${r.cwe.join(" ")}`.toLowerCase().includes(q));
  }, [data, category, kind, text]);

  const grouped = useMemo(() => {
    const m = new Map<string, Rule[]>();
    for (const r of rules) m.set(r.category, [...(m.get(r.category) ?? []), r]);
    const order = CATEGORIES.map((c) => c.code);
    return [...m.entries()].sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0]));
  }, [rules]);

  return (
    <>
      <PageHeader
        crumbs={[{ label: "Reference" }]}
        title="Rules library"
        meta={data ? <span>{data.length} rules · {data.filter((r) => r.kind === "indicator").length} heuristic · severity assigned by rule, never by AI</span> : undefined}
      />
      <div className="grid gap-x-8 gap-y-6 lg:grid-cols-[minmax(320px,380px)_minmax(0,1fr)]">
        <div className={cx("min-w-0", ruleId && "hidden lg:block")}>
          <div className="mb-3 space-y-2">
            <div className="relative">
              <Search size={14} aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-faint" />
              <Input aria-label="Search rules" placeholder="Search ID, title, description, CWE" value={text} onChange={(e) => setText(e.target.value)} className="pl-8" />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <Select aria-label="Category filter" value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="all">All categories</option>
                {CATEGORIES.map((c) => (
                  <option key={c.code} value={c.code}>
                    {c.code} · {c.label}
                  </option>
                ))}
              </Select>
              <Select aria-label="Type filter" value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="all">All types</option>
                <option value="finding">Findings</option>
                <option value="indicator">Indicators</option>
                <option value="observation">Observations</option>
              </Select>
            </div>
          </div>
          {loading && !data ? (
            <Loading rows={10} />
          ) : error ? (
            <ErrorState error={error} onRetry={reload} />
          ) : rules.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted">No rules match.</p>
          ) : (
            <Panel className="lg:max-h-[calc(100vh-13rem)] lg:overflow-y-auto">
              {grouped.map(([cat, list]) => (
                <div key={cat}>
                  <div className="sticky top-0 border-b border-line bg-surface-2 px-3 py-1.5 text-2xs font-medium uppercase tracking-wide text-muted">
                    {cat} · {categoryLabel(cat)} <span className="text-faint">({list.length})</span>
                  </div>
                  <ul>
                    {list.map((r) => {
                      const active = r.id === ruleId;
                      return (
                        <li key={r.id} className="border-b border-line last:border-b-0">
                          <Link
                            to={`/rules/${r.id}`}
                            aria-current={active ? "page" : undefined}
                            className={cx("flex items-start gap-2.5 px-3 py-2", active ? "bg-accent-soft" : "hover:bg-surface-2")}
                          >
                            <span className="mt-1.5">
                              <SeverityDot severity={r.default_severity} />
                            </span>
                            <span className="min-w-0 flex-1">
                              <span className="flex items-center justify-between gap-2">
                                <Mono className={active ? "font-medium text-accent" : "text-fg-2"}>{r.id}</Mono>
                                {r.kind !== "finding" && <span className="text-2xs text-muted">{r.kind}</span>}
                              </span>
                              <span className="block text-sm leading-5 text-fg">{r.title}</span>
                            </span>
                          </Link>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              ))}
            </Panel>
          )}
        </div>

        <div ref={detailRef} className="min-w-0">
          {ruleId ? (
            <>
              <Link to="/rules" className="mb-3 inline-flex items-center gap-1 text-xs text-muted hover:text-fg lg:hidden">
                <ArrowLeft size={14} aria-hidden /> All rules
              </Link>
              <RuleDetail ruleId={ruleId} />
            </>
          ) : (
            <div className="hidden lg:block">
              <Section title="About the rules">
                <div className="max-w-2xl space-y-3 text-sm leading-6 text-fg-2">
                  <p>
                    Each rule inspects configuration and metadata statically and produces one of three result types: <strong>findings</strong>{" "}
                    (condition confirmed in the input), <strong>indicators</strong> (heuristic, need manual validation) and{" "}
                    <strong>observations</strong> (informational).
                  </p>
                  <p>Severity comes from the rule&apos;s default and its documented modifiers. Select a rule to see its detection logic, limitations and remediation.</p>
                </div>
              </Section>
              {data && data.length === 0 && <EmptyState title="No rules loaded" />}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
