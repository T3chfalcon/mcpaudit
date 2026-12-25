import { useEffect, useState, type FormEvent, type ReactNode } from "react";

import {
  Button,
  Checkbox,
  CodeBlock,
  ErrorState,
  Field,
  Input,
  KeyValue,
  Loading,
  Mono,
  Notice,
  PageHeader,
  Select,
  useConfirm,
} from "../components/ui";
import { api } from "../lib/api";
import { formatBytes, formatRelative, formatStamp } from "../lib/format";
import type { SettingsView } from "../lib/types";
import { useAsync } from "../lib/useAsync";

/** One settings group: title and explanation on the left, controls on the right. */
function Row({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <section className="grid gap-x-10 gap-y-3 border-b border-line py-7 first:pt-0 last:border-b-0 lg:grid-cols-[260px_minmax(0,1fr)]">
      <div>
        <h2 className="text-sm font-semibold text-fg">{title}</h2>
        {description && <div className="mt-1 text-xs leading-5 text-muted">{description}</div>}
      </div>
      <div className="min-w-0 max-w-2xl">{children}</div>
    </section>
  );
}

function Feedback({ message, error }: { message?: string; error?: Error }) {
  return (
    <>
      {message && (
        <p role="status" className="text-sm text-ok">
          {message}
        </p>
      )}
      {error && <ErrorState error={error} title="Not saved" />}
    </>
  );
}

function Retention({ view, onSaved }: { view: SettingsView; onSaved: () => void }) {
  const [keepForever, setKeepForever] = useState(view.settings.retention_days === null);
  const [days, setDays] = useState(String(view.settings.retention_days ?? 90));
  const [message, setMessage] = useState<string>();
  const [error, setError] = useState<Error>();
  const [busy, setBusy] = useState(false);
  const [dialog, confirm] = useConfirm();

  useEffect(() => {
    setKeepForever(view.settings.retention_days === null);
    setDays(String(view.settings.retention_days ?? 90));
  }, [view]);

  const n = Number(days);
  const invalid = !keepForever && (!Number.isInteger(n) || n < 1 || n > 3650);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setMessage(undefined);
    setError(undefined);
    setBusy(true);
    try {
      await api.updateSettings({ retention_days: keepForever ? null : n });
      setMessage("Saved.");
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setBusy(false);
    }
  };

  const purge = async () => {
    const current = view.settings.retention_days;
    if (current === null) {
      setMessage("Retention is set to keep assessments forever; nothing to purge.");
      return;
    }
    const ok = await confirm({
      title: "Purge old assessments now?",
      body: <p>Every stored assessment older than {current} days is deleted, with its findings index and AI explanations. This cannot be undone.</p>,
      confirmLabel: "Purge now",
    });
    if (!ok) return;
    setMessage(undefined);
    setError(undefined);
    try {
      const r = await api.purge();
      setMessage(`Removed ${r.removed} assessment${r.removed === 1 ? "" : "s"} older than ${current} days.`);
    } catch (err) {
      setError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  return (
    <form onSubmit={(e) => void save(e)} className="space-y-4">
      {dialog}
      <Checkbox checked={keepForever} onChange={(e) => setKeepForever(e.target.checked)} label="Keep assessments forever" />
      <Field label="Delete assessments older than (days)" htmlFor="retention-days" hint="1–3650. Applied after every assessment; deleted rows are overwritten in the database file.">
        <Input id="retention-days" type="number" min={1} max={3650} disabled={keepForever} value={days} onChange={(e) => setDays(e.target.value)} className="w-32 font-mono" aria-invalid={invalid || undefined} />
      </Field>
      {invalid && <p className="text-xs text-danger">Enter a whole number of days between 1 and 3650.</p>}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={invalid} busy={busy}>
          Save
        </Button>
        <Button variant="danger" onClick={() => void purge()}>
          Purge now
        </Button>
      </div>
      <Feedback message={message} error={error} />
    </form>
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
  const [busy, setBusy] = useState(false);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setMessage(undefined);
    setError(undefined);
    setBusy(true);
    try {
      await api.updateSettings({ ai_enabled: enabled, ai_include_evidence: evidence, ai_model: model.trim(), ai_effort: effort });
      setMessage("Saved.");
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={(e) => void save(e)} className="space-y-4">
      <KeyValue
        labelWidth="15rem"
        items={[
          ["Anthropic SDK installed", view.ai.sdk_installed ? "Yes" : <span key="s" className="text-warn">No — install <Mono>mcpaudit[ai]</Mono></span>],
          ["ANTHROPIC_API_KEY set on the server", view.ai.api_key_env_set ? "Yes" : <span key="k" className="text-muted">No (an ant auth login profile also works)</span>],
        ]}
      />
      <div className="space-y-2.5">
        <Checkbox checked={enabled} onChange={(e) => setEnabled(e.target.checked)} label="Enable AI explanations" />
        <Checkbox
          checked={evidence}
          onChange={(e) => setEvidence(e.target.checked)}
          label="Include redacted evidence"
          hint="Also sends names, locations and masked evidence taken from the scanned files. Off: only MCPAudit's rule metadata, severities and result kinds are sent."
        />
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Model" htmlFor="ai-model">
          <Input id="ai-model" value={model} onChange={(e) => setModel(e.target.value)} className="font-mono" />
        </Field>
        <Field label="Effort" htmlFor="ai-effort">
          <Select id="ai-effort" value={effort} onChange={(e) => setEffort(e.target.value as typeof effort)}>
            {["low", "medium", "high", "xhigh", "max"].map((x) => (
              <option key={x} value={x}>
                {x}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <Button type="submit" variant="primary" busy={busy}>
        Save AI settings
      </Button>
      <Feedback message={message} error={error} />
    </form>
  );
}

export function SettingsPage() {
  const { data, error, loading, reload } = useAsync(() => api.settings(), []);
  const header = <PageHeader title="Settings" meta={data ? <span>MCPAudit <Mono>{data.version}</Mono></span> : undefined} />;
  if (loading && !data) return <>{header}<Loading rows={8} /></>;
  if (error) return <>{header}<ErrorState error={error} onRetry={reload} /></>;
  if (!data) return null;
  const v = data.vulndb;

  return (
    <>
      {header}
      <div>
        <Row title="Data retention" description="How long assessment results are kept on this server.">
          <Retention view={data} onSaved={reload} />
        </Row>

        <Row title="Vulnerability database" description="Offline OSV data used by known-vulnerability checks (MCP-DEP-001). Managed from the CLI on the server.">
          <div className="space-y-3">
            {!v.available ? (
              <Notice tone="warn" title="Not installed">
                Known-vulnerability checks (MCP-DEP-001) are reported as skipped.
              </Notice>
            ) : v.stale ? (
              <Notice tone="warn" title="Stale: older than 7 days">
                <Mono>{v.source}</Mono> · snapshot <Mono>{formatStamp(v.snapshot_at)}</Mono> ({formatRelative(v.snapshot_at)})
              </Notice>
            ) : (
              <Notice tone="ok" title="Current">
                <Mono>{v.source}</Mono> · snapshot <Mono>{formatStamp(v.snapshot_at)}</Mono> ({formatRelative(v.snapshot_at)})
              </Notice>
            )}
            <CodeBlock label="Update on the server">{"mcpaudit db download\nmcpaudit db status"}</CodeBlock>
            <p className="text-xs text-muted">The server picks up new data automatically.</p>
          </div>
        </Row>

        <Row title="Server configuration" description="Set by the operator through environment variables (docs/API.md). Read-only here.">
          <KeyValue
            labelWidth="12rem"
            items={[
              ["Files per upload", <Mono key="f">{data.limits.max_upload_files}</Mono>],
              ["Maximum file size", <Mono key="s">{formatBytes(data.limits.max_file_bytes)}</Mono>],
              ["Concurrent assessments", <Mono key="c">{data.limits.max_concurrent_scans}</Mono>],
              ["Directory scan roots", data.scan_roots.length ? <Mono key="r">{data.scan_roots.join(", ")}</Mono> : <span key="r" className="text-muted">Disabled (MCPAUDIT_SCAN_ROOTS unset)</span>],
              ["Assessment mode", "Static analysis only (live mode not available)"],
            ]}
          />
        </Row>

        <Row
          title="AI explanations"
          description={
            <>
              Optional. Explains findings and summarises assessments with Claude. Advisory only: it never creates findings or changes severities, and
              assessments never use it. Off by default.
            </>
          }
        >
          <AiSettings view={data} onSaved={reload} />
        </Row>
      </div>
    </>
  );
}
