import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { Card, ErrorBox, ExternalLink, KindBadge, Loading, PageHeader, SeverityBadge, inputClass } from "../components/ui";
import { api } from "../lib/api";
import { CATEGORIES, safeHref } from "../lib/format";
import { useAsync } from "../lib/useAsync";

export function RulesPage() {
  const { data, error, loading, reload } = useAsync(() => api.rules(), []);
  const [category, setCategory] = useState("all");
  const [text, setText] = useState("");
  const rules = useMemo(() => {
    const q = text.trim().toLowerCase();
    return (data ?? [])
      .filter((r) => category === "all" || r.category === category)
      .filter((r) => !q || `${r.id} ${r.title} ${r.description}`.toLowerCase().includes(q));
  }, [data, category, text]);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  return (
    <>
      <PageHeader title="Rule library" subtitle={`${data?.length ?? 0} deterministic and heuristic detection rules.`} />
      <div className="mb-3 grid gap-2 md:grid-cols-3">
        <select aria-label="Category filter" value={category} onChange={(e) => setCategory(e.target.value)} className={inputClass}>
          <option value="all">All categories</option>
          {CATEGORIES.map((c) => (
            <option key={c.code} value={c.code}>
              {c.code} — {c.label}
            </option>
          ))}
        </select>
        <input aria-label="Search rules" placeholder="Search rules…" value={text} onChange={(e) => setText(e.target.value)} className={`${inputClass} md:col-span-2`} />
      </div>
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-slate-500">
              <tr>
                <th className="py-2 pr-3 font-medium">Rule</th>
                <th className="py-2 pr-3 font-medium">Title</th>
                <th className="py-2 pr-3 font-medium">Kind</th>
                <th className="py-2 font-medium">Default severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="whitespace-nowrap py-2 pr-3 font-mono text-xs">
                    <Link className="text-blue-700 hover:underline dark:text-blue-300" to={`/rules/${r.id}`}>{r.id}</Link>
                  </td>
                  <td className="py-2 pr-3">{r.title}</td>
                  <td className="py-2 pr-3"><KindBadge kind={r.kind} /></td>
                  <td className="py-2"><SeverityBadge severity={r.default_severity} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {rules.length === 0 && <p className="py-6 text-center text-sm text-slate-500">No rules match.</p>}
        </div>
      </Card>
    </>
  );
}

export function RuleDetailPage() {
  const { ruleId = "" } = useParams();
  const { data: r, error, loading, reload } = useAsync(() => api.rule(ruleId), [ruleId]);
  if (loading && !r) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!r) return null;
  const sections: [string, string][] = [
    ["Description", r.description],
    ["Detection logic", r.detection_logic],
    ["Limitations", r.limitations],
    ["Impact", r.impact],
    ["Remediation", r.remediation],
  ];
  return (
    <>
      <p className="mb-2 text-sm">
        <Link className="text-blue-700 hover:underline dark:text-blue-300" to="/rules">← Rule library</Link>
      </p>
      <PageHeader
        title={`${r.id} · ${r.title}`}
        subtitle={
          <span className="flex flex-wrap items-center gap-2">
            <KindBadge kind={r.kind} /> default <SeverityBadge severity={r.default_severity} /> · confidence {r.default_confidence} · version {r.version}
          </span>
        }
      />
      {r.kind === "indicator" && (
        <p className="mb-4 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm dark:border-amber-800 dark:bg-amber-950">
          Heuristic rule: its results are indicators that require manual validation.
        </p>
      )}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          {sections.map(([title, body]) => (
            <Card key={title} title={title}>
              <p className="text-sm">{body}</p>
            </Card>
          ))}
        </div>
        <div className="space-y-4">
          <Card title="Applies to">
            <p className="text-sm">{r.applies_to.join(", ")}</p>
            {r.transports && <p className="mt-1 text-sm text-slate-500">Transports: {r.transports.join(", ")}</p>}
          </Card>
          {r.severity_modifiers.length > 0 && (
            <Card title="Severity modifiers">
              <ul className="space-y-2 text-sm">
                {r.severity_modifiers.map((m) => (
                  <li key={m.id}>
                    <span className="font-mono text-xs">{m.id}</span> → <SeverityBadge severity={m.severity} />
                    <div className="text-slate-500">{m.description}</div>
                  </li>
                ))}
              </ul>
            </Card>
          )}
          <Card title="References">
            <ul className="space-y-1 text-sm">
              {r.cwe.map((c) => <li key={c} className="font-mono text-xs">{c}</li>)}
              {r.references.map((ref) => {
                const href = safeHref(ref);
                return <li key={ref}>{href ? <ExternalLink href={href}>{ref}</ExternalLink> : ref}</li>;
              })}
            </ul>
          </Card>
        </div>
      </div>
    </>
  );
}
