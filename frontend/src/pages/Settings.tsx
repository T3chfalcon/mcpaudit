import { useEffect, useState, type FormEvent } from "react";

import { Button, Card, ErrorBox, Loading, PageHeader, inputClass } from "../components/ui";
import { api } from "../lib/api";
import { formatBytes, formatDate } from "../lib/format";
import { useAsync } from "../lib/useAsync";

export function SettingsPage() {
  const { data, error, loading, reload } = useAsync(() => api.settings(), []);
  const [keepForever, setKeepForever] = useState(false);
  const [days, setDays] = useState("90");
  const [message, setMessage] = useState<string>();
  const [saveError, setSaveError] = useState<Error>();

  useEffect(() => {
    if (!data) return;
    setKeepForever(data.settings.retention_days === null);
    setDays(String(data.settings.retention_days ?? 90));
  }, [data]);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setMessage(undefined);
    setSaveError(undefined);
    try {
      await api.updateSettings({ retention_days: keepForever ? null : Number(days) });
      setMessage("Saved.");
      reload();
    } catch (err) {
      setSaveError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  const purge = async () => {
    setMessage(undefined);
    setSaveError(undefined);
    try {
      const r = await api.purge();
      setMessage(`Removed ${r.removed} scan(s) older than the retention period.`);
    } catch (err) {
      setSaveError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  const v = data.vulndb;
  return (
    <>
      <PageHeader title="Settings" subtitle={`MCPAudit ${data.version}`} />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Data retention">
          <form onSubmit={(e) => void save(e)} className="space-y-3 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={keepForever} onChange={(e) => setKeepForever(e.target.checked)} /> Keep scans forever
            </label>
            <label className="block">
              <span className="mb-1 block font-medium">Delete scans older than (days)</span>
              <input type="number" min={1} max={3650} disabled={keepForever} value={days} onChange={(e) => setDays(e.target.value)} className={`${inputClass} max-w-32`} />
            </label>
            <p className="text-xs text-slate-500">Applied after every scan. Deleted data is overwritten in the database file.</p>
            <div className="flex gap-2">
              <Button type="submit" variant="primary">Save</Button>
              <Button onClick={() => void purge()}>Purge now</Button>
            </div>
            {message && <p role="status" className="text-emerald-700 dark:text-emerald-300">{message}</p>}
            {saveError && <ErrorBox error={saveError} />}
          </form>
        </Card>

        <Card title="Vulnerability database">
          {v.available ? (
            <p className="text-sm">
              {v.source}, snapshot {formatDate(v.snapshot_at)}
              {v.stale && <span className="ml-1 font-medium text-amber-700 dark:text-amber-300">(stale: older than 7 days)</span>}
            </p>
          ) : (
            <p className="text-sm text-amber-700 dark:text-amber-300">
              Not installed. Known-vulnerability checks (MCP-DEP-001) are reported as skipped.
            </p>
          )}
          <p className="mt-2 text-xs text-slate-500">
            Managed from the CLI on the server: <code>mcpaudit db import &lt;osv-zip&gt;</code> or <code>mcpaudit db download</code>. The
            server picks up new data automatically.
          </p>
        </Card>

        <Card title="Scanner configuration">
          <dl className="grid grid-cols-2 gap-y-1 text-sm">
            <dt>Files per upload</dt><dd>{data.limits.max_upload_files}</dd>
            <dt>Max file size</dt><dd>{formatBytes(data.limits.max_file_bytes)}</dd>
            <dt>Concurrent scans</dt><dd>{data.limits.max_concurrent_scans}</dd>
            <dt>Directory scan roots</dt><dd>{data.scan_roots.length ? data.scan_roots.join(", ") : "disabled"}</dd>
            <dt>Scan mode</dt><dd>static (live mode not available)</dd>
          </dl>
          <p className="mt-2 text-xs text-slate-500">These are set by the server operator through environment variables (see docs/API.md).</p>
        </Card>

        <Card title="AI explanations">
          <p className="text-sm">
            Not available in this version. MCPAudit makes no AI or other external calls when scanning, and severities are always produced by
            deterministic rules.
          </p>
          <p className="mt-2 text-xs text-slate-500">An optional, explanation-only integration is planned; it will be off by default.</p>
        </Card>
      </div>
    </>
  );
}
