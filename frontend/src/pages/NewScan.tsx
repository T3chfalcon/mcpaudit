import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import { Button, Card, ErrorBox, PageHeader, inputClass } from "../components/ui";
import { api } from "../lib/api";
import { CATEGORIES, CLIENT_FORMATS, formatBytes } from "../lib/format";
import { useAsync } from "../lib/useAsync";

const FAIL_ON = ["critical", "high", "medium", "low", "info", "none"];
const ACCEPT = ".json,.jsonc,.toml,.txt";

function Options({
  project,
  setProject,
  categories,
  setCategories,
  clientFormat,
  setClientFormat,
  failOn,
  setFailOn,
}: {
  project: string;
  setProject: (v: string) => void;
  categories: string[];
  setCategories: (v: string[]) => void;
  clientFormat: string;
  setClientFormat: (v: string) => void;
  failOn: string;
  setFailOn: (v: string) => void;
}) {
  const toggle = (code: string) =>
    setCategories(categories.includes(code) ? categories.filter((c) => c !== code) : [...categories, code]);
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <label className="block text-sm">
        <span className="mb-1 block font-medium">Project ID</span>
        <input value={project} onChange={(e) => setProject(e.target.value)} maxLength={200} placeholder="upload" className={inputClass} />
        <span className="mt-1 block text-xs text-slate-500">Scans of the same project are compared for tool-definition changes (MCP-TOOL-010).</span>
      </label>
      <label className="block text-sm">
        <span className="mb-1 block font-medium">Client format</span>
        <select value={clientFormat} onChange={(e) => setClientFormat(e.target.value)} className={inputClass}>
          <option value="auto">Detect automatically</option>
          {CLIENT_FORMATS.map((f) => (
            <option key={f} value={f}>
              {f}
            </option>
          ))}
        </select>
        <span className="mt-1 block text-xs text-slate-500">Override only when detection is ambiguous (e.g. Cline URLs without a type are SSE).</span>
      </label>
      <fieldset className="text-sm">
        <legend className="mb-1 font-medium">Categories</legend>
        <p className="mb-2 text-xs text-slate-500">None selected = all categories.</p>
        <div className="grid grid-cols-2 gap-1">
          {CATEGORIES.map((c) => (
            <label key={c.code} className="flex items-center gap-2">
              <input type="checkbox" checked={categories.includes(c.code)} onChange={() => toggle(c.code)} />
              <span>
                <span className="font-mono text-xs">{c.code}</span> {c.label}
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      <label className="block text-sm">
        <span className="mb-1 block font-medium">Gate threshold</span>
        <select value={failOn} onChange={(e) => setFailOn(e.target.value)} className={inputClass}>
          {FAIL_ON.map((f) => (
            <option key={f} value={f}>
              {f}
            </option>
          ))}
        </select>
        <span className="mt-1 block text-xs text-slate-500">Lowest severity that fails the gate. Low-confidence indicators never fail it.</span>
      </label>
    </div>
  );
}

export function NewScanPage() {
  const navigate = useNavigate();
  const settings = useAsync(() => api.settings(), []);
  const [files, setFiles] = useState<File[]>([]);
  const [project, setProject] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [clientFormat, setClientFormat] = useState("auto");
  const [failOn, setFailOn] = useState("high");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  const [root, setRoot] = useState("");
  const [path, setPath] = useState("");

  const limits = settings.data?.limits;
  const roots = settings.data?.scan_roots ?? [];

  const go = async (run: () => Promise<{ scan: { scan_id: string } }>) => {
    setBusy(true);
    setError(undefined);
    try {
      const created = await run();
      navigate(`/scans/${encodeURIComponent(created.scan.scan_id)}`);
    } catch (e) {
      setError(e instanceof Error ? e : new Error(String(e)));
    } finally {
      setBusy(false);
    }
  };

  const submitUpload = (e: FormEvent) => {
    e.preventDefault();
    const form = new FormData();
    files.forEach((f) => form.append("files", f, f.name));
    if (project.trim()) form.append("project_id", project.trim());
    categories.forEach((c) => form.append("categories", c));
    if (clientFormat !== "auto") form.append("client_format", clientFormat);
    form.append("fail_on", failOn);
    void go(() => api.upload(form));
  };

  const submitDirectory = (e: FormEvent) => {
    e.preventDefault();
    void go(() =>
      api.scanDirectory({
        root: root || roots[0] || "",
        path,
        ...(project.trim() ? { project_id: project.trim() } : {}),
        categories,
        ...(clientFormat !== "auto" ? { client_format: clientFormat } : {}),
        fail_on: failOn === "none" ? null : failOn,
      }),
    );
  };

  const tooMany = limits ? files.length > limits.max_upload_files : false;
  const tooBig = limits ? files.filter((f) => f.size > limits.max_file_bytes) : [];

  return (
    <>
      <PageHeader title="New scan" subtitle="Static analysis of MCP configurations, tool metadata and dependency manifests." />
      {error && (
        <div className="mb-4">
          <ErrorBox error={error} />
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card title="Upload files">
            <form onSubmit={submitUpload} className="space-y-4">
              <div className="text-sm">
                <label htmlFor="scan-files" className="mb-1 block font-medium">
                  Configuration files
                </label>
                <input
                  id="scan-files"
                  type="file"
                  multiple
                  accept={ACCEPT}
                  aria-describedby="scan-files-hint"
                  onChange={(e) => setFiles(Array.from(e.target.files ?? []))}
                  className="block w-full text-sm file:mr-3 file:rounded-md file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 dark:file:border-slate-700 dark:file:bg-slate-900"
                />
                <p id="scan-files-hint" className="mt-1 text-xs text-slate-500">
                  .json, .jsonc, .toml and requirements*.txt — for example claude_desktop_config.json, .mcp.json, mcp.json,
                  config.toml, a tools/list export, package.json, server.json.
                </p>
              </div>
              {files.length > 0 && (
                <ul className="text-xs text-slate-600 dark:text-slate-300">
                  {files.map((f) => (
                    <li key={f.name + f.size}>
                      {f.name} <span className="text-slate-400">({formatBytes(f.size)})</span>
                    </li>
                  ))}
                </ul>
              )}
              {tooMany && limits && <p className="text-sm text-red-700">At most {limits.max_upload_files} files per scan.</p>}
              {tooBig.length > 0 && limits && (
                <p className="text-sm text-red-700">
                  Over {formatBytes(limits.max_file_bytes)}: {tooBig.map((f) => f.name).join(", ")}
                </p>
              )}
              <Options {...{ project, setProject, categories, setCategories, clientFormat, setClientFormat, failOn, setFailOn }} />
              <Button type="submit" variant="primary" disabled={busy || files.length === 0 || tooMany || tooBig.length > 0}>
                {busy ? "Scanning…" : "Scan files"}
              </Button>
            </form>
          </Card>

          <Card title="Scan a project directory on the server">
            {roots.length === 0 ? (
              <div className="text-sm text-slate-600 dark:text-slate-300">
                <p>Server-side directory scans are disabled on this server.</p>
                <p className="mt-2">
                  Scan a project from a terminal instead: <code className="rounded bg-slate-100 px-1 dark:bg-slate-800">mcpaudit scan /path/to/project</code>{" "}
                  (results appear in Scan history when the CLI and server share a data directory), or ask the operator to set{" "}
                  <code>MCPAUDIT_SCAN_ROOTS</code>.
                </p>
              </div>
            ) : (
              <form onSubmit={submitDirectory} className="space-y-3">
                <div className="grid gap-3 md:grid-cols-2">
                  <label className="block text-sm">
                    <span className="mb-1 block font-medium">Scan root</span>
                    <select value={root || roots[0]} onChange={(e) => setRoot(e.target.value)} className={inputClass}>
                      {roots.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="block text-sm">
                    <span className="mb-1 block font-medium">Path inside the root</span>
                    <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="my-project" className={inputClass} />
                  </label>
                </div>
                <p className="text-xs text-slate-500">Uses the options above. Paths cannot leave the configured root.</p>
                <Button type="submit" variant="primary" disabled={busy}>
                  {busy ? "Scanning…" : "Scan directory"}
                </Button>
              </form>
            )}
          </Card>
        </div>

        <Card title="What this scan does — and does not do">
          <ul className="list-disc space-y-2 pl-4 text-sm text-slate-600 dark:text-slate-300">
            <li>
              <strong>Static only.</strong> Files are parsed as data. Nothing they name is executed, installed or contacted.
            </li>
            <li>Uploads are held in memory for the scan and not written to disk. Only the redacted result is stored.</li>
            <li>Secrets found in files are masked in every result and report.</li>
            <li>
              Prompt-injection and some tool results are <em>indicators</em>: heuristics that need manual review.
            </li>
            <li>A clean result is not proof of safety: server code, runtime behaviour and tool output are not examined.</li>
            <li>
              Known-vulnerability checks need an imported OSV database (<code>mcpaudit db import</code>); otherwise they are
              reported as <strong>skipped</strong>.
            </li>
            <li>Live connections to MCP servers are not available in this version.</li>
            {limits && (
              <li>
                Limits: {limits.max_upload_files} files × {formatBytes(limits.max_file_bytes)}; {limits.max_concurrent_scans} concurrent scans.
              </li>
            )}
          </ul>
        </Card>
      </div>
    </>
  );
}
