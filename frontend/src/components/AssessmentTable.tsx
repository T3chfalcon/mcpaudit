import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { formatStamp, shortId } from "../lib/format";
import type { ScanSummary } from "../lib/types";
import { Mono, SeverityCounts, SeverityTag, TableScroll, cx } from "./ui";

const SOURCE_LABEL: Record<string, string> = {
  cli: "CLI",
  "api-upload": "Upload",
  "api-directory": "Directory",
};

export function sourceLabel(source: string): string {
  return SOURCE_LABEL[source] ?? source;
}

/** Coverage cell: how many checks were skipped or could not be performed. */
export function Coverage({ skipped, errors }: { skipped: number; errors: number }) {
  if (!skipped && !errors) return <span className="text-xs text-muted">Complete</span>;
  return (
    <span className="inline-flex flex-wrap gap-x-2 text-xs">
      {errors > 0 && <span className="font-medium text-danger">{errors} not performed</span>}
      {skipped > 0 && <span className="text-warn">{skipped} skipped</span>}
    </span>
  );
}

export function AssessmentTable({
  scans,
  label,
  selectable,
  selected = [],
  onToggle,
  extra,
  compact,
}: {
  scans: ScanSummary[];
  label: string;
  selectable?: boolean;
  selected?: string[];
  onToggle?: (id: string) => void;
  /** Optional trailing column (e.g. export actions on the Reports page). */
  extra?: { header: string; cell: (s: ScanSummary) => ReactNode };
  compact?: boolean;
}) {
  return (
    <TableScroll label={label}>
      <table className="table">
        <thead>
          <tr>
            {selectable && (
              <th className="w-8">
                <span className="sr-only">Select</span>
              </th>
            )}
            <th>Assessment</th>
            <th>Finished</th>
            <th>Result</th>
            <th title="Critical · High · Medium · Low (open, not suppressed)">C · H · M · L</th>
            <th>Coverage</th>
            {!compact && <th>Source</th>}
            {extra && <th className="text-right">{extra.header}</th>}
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => {
            const isSelected = selected.includes(s.scan_id);
            return (
              <tr key={s.scan_id} className={cx("row-link", isSelected && "[&>td]:bg-accent-soft")}>
                {selectable && (
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Select scan ${s.scan_id}`}
                      checked={isSelected}
                      onChange={() => onToggle?.(s.scan_id)}
                      className="mt-[3px] size-3.5"
                    />
                  </td>
                )}
                <td className="min-w-48">
                  <Link to={`/assessments/${encodeURIComponent(s.scan_id)}`} className="font-medium text-fg hover:text-accent hover:underline">
                    {s.project_id}
                  </Link>
                  <div>
                    <Mono className="text-muted" title={s.scan_id}>
                      {shortId(s.scan_id)}
                    </Mono>
                  </div>
                </td>
                <td className="whitespace-nowrap">
                  <Mono className="text-fg-2">{formatStamp(s.finished_at)}</Mono>
                </td>
                <td className="whitespace-nowrap">
                  <span className="inline-flex items-center gap-2">
                    <SeverityTag severity={s.risk_rating} />
                    <span className="text-xs text-muted tabular-nums" title="Risk score (0–100)">
                      {s.risk_score}
                    </span>
                  </span>
                </td>
                <td className="whitespace-nowrap">
                  <SeverityCounts counts={s.counts} />
                </td>
                <td>
                  <Coverage skipped={s.checks_skipped} errors={s.checks_error} />
                </td>
                {!compact && <td className="text-xs text-muted">{sourceLabel(s.source)}</td>}
                {extra && <td className="text-right whitespace-nowrap">{extra.cell(s)}</td>}
              </tr>
            );
          })}
        </tbody>
      </table>
    </TableScroll>
  );
}
