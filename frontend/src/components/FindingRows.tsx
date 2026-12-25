import { Link } from "react-router-dom";

import { formatStamp } from "../lib/format";
import type { FindingIndexEntry } from "../lib/types";
import { ConfidenceTag, KindTag, Mono, SeverityTag, TableScroll, cx } from "./ui";

export function findingHref(scanId: string, findingId: string): string {
  return `/assessments/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}`;
}

/** Compact, information-dense rows for the cross-assessment findings index. */
export function FindingRows({ rows, label, showProject, compact }: { rows: FindingIndexEntry[]; label: string; showProject?: boolean; compact?: boolean }) {
  return (
    <TableScroll label={label}>
      <table className="table">
        <thead>
          <tr>
            <th className="w-24">Severity</th>
            <th>Result</th>
            <th>Affected</th>
            {!compact && <th>Location</th>}
            {showProject && <th>Assessment</th>}
            {!compact && <th>Type</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((f) => (
            <tr key={`${f.scan_id}-${f.finding_id}`} className={cx("row-link", f.suppressed && "opacity-60")}>
              <td className="whitespace-nowrap">
                <SeverityTag severity={f.severity} />
              </td>
              <td className="min-w-64">
                <Link to={findingHref(f.scan_id, f.finding_id)} className="text-fg hover:text-accent hover:underline">
                  {f.title}
                </Link>
                <div className="flex flex-wrap items-center gap-x-2 text-muted">
                  <Mono>{f.rule_id}</Mono>
                  {compact && f.kind !== "finding" && <span className="text-xs">· {f.kind}</span>}
                  {f.suppressed && <span className="text-xs">· suppressed</span>}
                </div>
                {compact && (
                  <Mono className="block truncate text-faint" title={`${f.file}${f.line ? `:${f.line}` : ""}`}>
                    {f.file || "(scan)"}
                    {f.line ? `:${f.line}` : ""}
                  </Mono>
                )}
              </td>
              <td className="max-w-56 text-fg-2">
                <span className="text-xs text-muted">{f.affected_type}</span>
                <div className="break-words">{f.affected_name}</div>
              </td>
              {!compact && (
                <td className="max-w-64 whitespace-nowrap">
                  <Mono className="block truncate text-fg-2" title={`${f.file}${f.line ? `:${f.line}` : ""}`}>
                    {f.file || "(scan)"}
                    {f.line ? `:${f.line}` : ""}
                  </Mono>
                </td>
              )}
              {showProject && (
                <td className="whitespace-nowrap">
                  <Link to={`/assessments/${encodeURIComponent(f.scan_id)}`} className="text-fg-2 hover:text-accent hover:underline">
                    {f.project_id}
                  </Link>
                  <div>
                    <Mono className="text-muted">{formatStamp(f.finished_at)}</Mono>
                  </div>
                </td>
              )}
              {!compact && (
                <td className="whitespace-nowrap">
                  <div className="flex flex-col items-start gap-1">
                    <KindTag kind={f.kind} />
                    <ConfidenceTag confidence={f.confidence} />
                  </div>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  );
}
