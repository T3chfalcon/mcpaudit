import { useEffect, useState, type FormEvent } from "react";

import { Button, Card, ErrorBox, Loading, PageHeader, inputClass } from "../components/ui";
import { api } from "../lib/api";
import { formatBytes, formatDate } from "../lib/format";
import type { SettingsView } from "../lib/types";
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

        <AiSettings view={data} onSaved={reload} />
      </div>
    </>
  );
}

function AiSettings({ view, onSaved }: { view: SettingsView; onSaved: () => void }) {
  const st = view.settings;
  const [enabled, setEnabled] = useState(st.ai_enabled);
  const [evidence, setEvidence] = useState(st.ai_include_evidence);
  const [model, setModel] = useState(st.ai_model);
  const [effort, setEffort] = useState(st.ai_effort);
  const [message, setMessage] = useState<string>();
  const [error, setError] = useState<Error>();

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setMessage(undefined);
    setError(undefined);
    try {
      await api.updateSettings({ ai_enabled: enabled, ai_include_evidence: evidence, ai_model: model.trim(), ai_effort: effort });
      setMessage("Saved.");
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  return (
    <Card title="AI explanations (optional)">
      <form onSubmit={(e) => void save(e)} className="space-y-3 text-sm">
        <p className="text-slate-600 dark:text-slate-300">
          Explains findings and summarises scans with Claude. Advisory only: it never creates findings or changes severities, and
          scanning never uses it. Off by default.
        </p>
        <dl className="grid grid-cols-2 gap-y-1 text-xs">
          <dt>Anthropic SDK installed</dt>
          <dd>{view.ai.sdk_installed ? "yes" : "no (pip install 'mcpaudit[ai]')"}</dd>
          <dt>ANTHROPIC_API_KEY set on the server</dt>
          <dd>{view.ai.api_key_env_set ? "yes" : "no (an ant auth login profile also works)"}</dd>
        </dl>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enable AI explanations
        </label>
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-1" checked={evidence} onChange={(e) => setEvidence(e.target.checked)} />
          <span>
            Include redacted evidence
            <span className="block text-xs text-slate-500">
              Also sends names, locations and masked evidence taken from the scanned files. Off: only MCPAudit&apos;s rule metadata,
              severities and result kinds are sent.
            </span>
          </span>
        </label>
        <div className="grid grid-cols-2 gap-3">
          <label className="block">
            <span className="mb-1 block font-medium">Model</span>
            <input value={model} onChange={(e) => setModel(e.target.value)} className={inputClass} />
          </label>
          <label className="block">
            <span className="mb-1 block font-medium">Effort</span>
            <select value={effort} onChange={(e) => setEffort(e.target.value as typeof effort)} className={inputClass}>
              {["low", "medium", "high", "xhigh", "max"].map((x) => (
                <option key={x} value={x}>{x}</option>
              ))}
            </select>
          </label>
        </div>
        <Button type="submit" variant="primary">Save AI settings</Button>
        {message && <p role="status" className="text-emerald-700 dark:text-emerald-300">{message}</p>}
        {error && <ErrorBox error={error} />}
      </form>
    </Card>
  );
}
