import type { ScanSummary } from "../lib/types";
import { SEVERITIES, formatDate } from "../lib/format";
import { SeverityBadge, TextLink } from "./ui";

export function ScanTable({
  scans,
  selectable,
  selected,
  onToggle,
}: {
  scans: ScanSummary[];
  selectable?: boolean;
  selected?: string[];
  onToggle?: (id: string) => void;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="text-left text-xs text-slate-500 dark:text-slate-400">
          <tr>
            {selectable && <th className="py-2 pr-2"><span className="sr-only">Select</span></th>}
            <th className="py-2 pr-3 font-medium">Project</th>
            <th className="py-2 pr-3 font-medium">Finished</th>
            <th className="py-2 pr-3 font-medium">Risk</th>
            {SEVERITIES.slice(0, 4).map((s) => (
              <th key={s} className="py-2 pr-3 text-right font-medium capitalize">
                {s}
              </th>
            ))}
            <th className="py-2 pr-3 text-right font-medium" title="Checks skipped (for example: no vulnerability database)">
              Skipped
            </th>
            <th className="py-2 font-medium">Source</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
          {scans.map((s) => (
            <tr key={s.scan_id}>
              {selectable && (
                <td className="py-2 pr-2">
                  <input
                    type="checkbox"
                    aria-label={`Select scan ${s.scan_id}`}
                    checked={selected?.includes(s.scan_id) ?? false}
                    onChange={() => onToggle?.(s.scan_id)}
                  />
                </td>
              )}
              <td className="py-2 pr-3">
                <TextLink to={`/scans/${encodeURIComponent(s.scan_id)}`}>{s.project_id}</TextLink>
                <div className="font-mono text-[11px] text-slate-500">{s.scan_id}</div>
              </td>
              <td className="whitespace-nowrap py-2 pr-3">{formatDate(s.finished_at)}</td>
              <td className="py-2 pr-3">
                <SeverityBadge severity={s.risk_rating} /> <span className="tabular-nums text-slate-500">{s.risk_score}</span>
              </td>
              {SEVERITIES.slice(0, 4).map((sev) => (
                <td key={sev} className={`py-2 pr-3 text-right tabular-nums ${s.counts[sev] ? "" : "text-slate-400"}`}>
                  {s.counts[sev]}
                </td>
              ))}
              <td className={`py-2 pr-3 text-right tabular-nums ${s.checks_skipped ? "text-amber-700 dark:text-amber-300" : "text-slate-400"}`}>
                {s.checks_skipped}
              </td>
              <td className="py-2 text-xs text-slate-500">{s.source}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
