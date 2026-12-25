import { FileUp, FolderTree, Radio, X } from "lucide-react";
import { useRef, useState, type DragEvent, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import {
  Button,
  Checkbox,
  ErrorState,
  Field,
  ICON,
  Input,
  Mono,
  Notice,
  PageHeader,
  Panel,
  Section,
  Select,
  cx,
} from "../components/ui";
import { api } from "../lib/api";
import { CATEGORIES, CLIENT_FORMATS, formatBytes } from "../lib/format";
import { dbState, useStatus } from "../lib/status";
import type { ScanCreated } from "../lib/types";

const FAIL_ON = ["critical", "high", "medium", "low", "info", "none"];
const ACCEPT = ".json,.jsonc,.toml,.txt";
const ACCEPTED = /\.(json|jsonc|toml)$|^requirements.*\.txt$/i;

type Method = "files" | "directory" | "live";

const FORMATS: { client: string; files: string; verified: boolean }[] = [
  { client: "Claude Code", files: ".mcp.json · ~/.claude.json", verified: true },
  { client: "VS Code / Copilot", files: ".vscode/mcp.json · settings.json", verified: true },
  { client: "Cline / Roo", files: "cline_mcp_settings.json", verified: true },
  { client: "Claude Desktop", files: "claude_desktop_config.json", verified: false },
  { client: "Cursor", files: ".cursor/mcp.json", verified: false },
  { client: "Windsurf", files: "mcp_config.json", verified: false },
  { client: "Codex CLI", files: "config.toml", verified: false },
  { client: "MCP Registry", files: "server.json", verified: false },
];

const OTHER_INPUTS: [string, string][] = [
  ["Tool metadata", "tools/list, resources/list, prompts/list exports (JSON)"],
  ["Dependencies", "package.json, package-lock.json, requirements*.txt, pyproject.toml"],
  ["Authorization", "OAuth authorization-server and protected-resource metadata (JSON)"],
];

function MethodOption({
  value,
  current,
  onSelect,
  icon: Icon,
  title,
  description,
  disabled,
  badge,
}: {
  value: Method;
  current: Method;
  onSelect: (m: Method) => void;
  icon: typeof FileUp;
  title: string;
  description: string;
  disabled?: boolean;
  badge?: string;
}) {
  const active = current === value;
  return (
    <button
      type="button"
      role="radio"
      aria-checked={active}
      aria-disabled={disabled || undefined}
      disabled={disabled}
      onClick={() => onSelect(value)}
      className={cx(
        "flex w-full items-start gap-3 rounded-md border px-3 py-2.5 text-left",
        active ? "border-accent bg-accent-soft" : "border-line bg-surface hover:border-line-strong",
        disabled && "cursor-not-allowed opacity-60 hover:border-line",
      )}
    >
      <Icon {...ICON} aria-hidden className={cx("mt-0.5 shrink-0", active ? "text-accent" : "text-muted")} />
      <span className="min-w-0">
        <span className="flex flex-wrap items-center gap-2 text-sm font-medium text-fg">
          {title}
          {badge && <span className="rounded-sm border border-line px-1 text-2xs font-medium text-muted">{badge}</span>}
        </span>
        <span className="block text-xs text-muted">{description}</span>
      </span>
    </button>
  );
}

export function NewAssessmentPage() {
  const navigate = useNavigate();
  const status = useStatus();
  const [method, setMethod] = useState<Method>("files");
  const [files, setFiles] = useState<File[]>([]);
  const [project, setProject] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [clientFormat, setClientFormat] = useState("auto");
  const [failOn, setFailOn] = useState("high");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();
  const [root, setRoot] = useState("");
  const [path, setPath] = useState("");
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  const limits = status.data?.limits;
  const roots = status.data?.scan_roots ?? [];
  const db = dbState(status.data);

  const go = async (run: () => Promise<ScanCreated>) => {
    setBusy(true);
    setError(undefined);
    try {
      const created = await run();
      navigate(`/assessments/${encodeURIComponent(created.scan.scan_id)}`, { state: { unsupported: created.unsupported_files ?? [] } });
    } catch (e) {
      setError(e instanceof Error ? e : new Error(String(e)));
    } finally {
      setBusy(false);
    }
  };

  const addFiles = (list: FileList | null) => {
    if (!list) return;
    const incoming = Array.from(list);
    setFiles((cur) => {
      const names = new Set(cur.map((f) => f.name + f.size));
      return [...cur, ...incoming.filter((f) => !names.has(f.name + f.size))];
    });
  };
  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    addFiles(e.dataTransfer.files);
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (method === "files") {
      const form = new FormData();
      files.forEach((f) => form.append("files", f, f.name));
      if (project.trim()) form.append("project_id", project.trim());
      categories.forEach((c) => form.append("categories", c));
      if (clientFormat !== "auto") form.append("client_format", clientFormat);
      form.append("fail_on", failOn);
      void go(() => api.upload(form));
    } else if (method === "directory") {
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
    }
  };

  const tooMany = limits ? files.length > limits.max_upload_files : false;
  const tooBig = limits ? files.filter((f) => f.size > limits.max_file_bytes) : [];
  const unsupported = files.filter((f) => !ACCEPTED.test(f.name));
  const canSubmit =
    !busy && (method === "files" ? files.length > 0 && !tooMany && tooBig.length === 0 : method === "directory" ? roots.length > 0 : false);
  const toggleCategory = (code: string) => setCategories((c) => (c.includes(code) ? c.filter((x) => x !== code) : [...c, code]));

  return (
    <>
      <PageHeader crumbs={[{ label: "Assess" }]} title="New assessment" meta="Static analysis of MCP client configuration, tool metadata, dependencies and authorization metadata." />

      <form onSubmit={submit} className="grid gap-x-10 gap-y-8 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-8">
          {error && <ErrorState error={error} title="The assessment could not be started" />}

          <Section title="1 · Input">
            <div role="radiogroup" aria-label="Assessment input" className="grid gap-2 md:grid-cols-3">
              <MethodOption value="files" current={method} onSelect={setMethod} icon={FileUp} title="Configuration files" description="Upload files from your machine. Held in memory only." />
              <MethodOption
                value="directory"
                current={method}
                onSelect={setMethod}
                icon={FolderTree}
                title="Server directory"
                description={roots.length ? "Walk a project directory inside an allowed root." : "Disabled: no scan roots configured."}
                disabled={!roots.length}
              />
              <MethodOption value="live" current={method} onSelect={setMethod} icon={Radio} title="Live server" description="Connect to a running MCP server." disabled badge="Not available" />
            </div>

            <div className="mt-4">
              {method === "files" && (
                <div className="space-y-3">
                  <div
                    onDragOver={(e) => {
                      e.preventDefault();
                      setDragging(true);
                    }}
                    onDragLeave={() => setDragging(false)}
                    onDrop={onDrop}
                    className={cx("rounded-md border border-dashed px-4 py-5", dragging ? "border-accent bg-accent-soft" : "border-line-strong bg-surface")}
                  >
                    <label htmlFor="scan-files" className="block text-sm font-medium text-fg">
                      Configuration files
                    </label>
                    <p id="scan-files-hint" className="mt-0.5 text-xs text-muted">
                      Drop files here or choose them. Accepted: .json, .jsonc, .toml, requirements*.txt
                      {limits && <> · up to {limits.max_upload_files} files, {formatBytes(limits.max_file_bytes)} each</>}.
                    </p>
                    <input
                      ref={fileInput}
                      id="scan-files"
                      type="file"
                      multiple
                      accept={ACCEPT}
                      aria-describedby="scan-files-hint"
                      onChange={(e) => {
                        addFiles(e.target.files);
                        e.target.value = "";
                      }}
                      className="mt-3 block w-full text-sm text-fg-2 file:mr-3 file:h-8 file:rounded-md file:border file:border-line-strong file:bg-surface file:px-3 file:text-sm file:font-medium file:text-fg hover:file:bg-surface-2"
                    />
                  </div>
                  {files.length > 0 && (
                    <Panel>
                      <ul className="divide-y divide-line" aria-label="Selected files">
                        {files.map((f) => {
                          const big = limits && f.size > limits.max_file_bytes;
                          const unknown = !ACCEPTED.test(f.name);
                          return (
                            <li key={f.name + f.size} className="flex items-center justify-between gap-3 px-3 py-1.5">
                              <span className="min-w-0">
                                <Mono className="text-fg">{f.name}</Mono>{" "}
                                <span className="text-xs text-muted">{formatBytes(f.size)}</span>
                                {big && <span className="ml-2 text-xs font-medium text-danger">exceeds size limit</span>}
                                {unknown && !big && <span className="ml-2 text-xs text-warn">unsupported type: will be reported, not analysed</span>}
                              </span>
                              <button
                                type="button"
                                aria-label={`Remove ${f.name}`}
                                onClick={() => setFiles((cur) => cur.filter((x) => x !== f))}
                                className="inline-flex size-6 items-center justify-center rounded-sm text-muted hover:bg-surface-2 hover:text-fg"
                              >
                                <X size={14} aria-hidden />
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    </Panel>
                  )}
                  {tooMany && limits && (
                    <Notice tone="danger" role="alert">
                      At most {limits.max_upload_files} files per assessment; {files.length} selected.
                    </Notice>
                  )}
                  {unsupported.length > 0 && (
                    <Notice tone="warn">
                      {unsupported.length} file{unsupported.length === 1 ? "" : "s"} with an unsupported type. MCPAudit lists unsupported files in the
                      result instead of analysing them.
                    </Notice>
                  )}
                </div>
              )}
              {method === "directory" && roots.length > 0 && (
                <div className="grid gap-4 md:grid-cols-2">
                  <Field label="Scan root" htmlFor="scan-root" hint="Configured by the operator (MCPAUDIT_SCAN_ROOTS).">
                    <Select id="scan-root" value={root || roots[0]} onChange={(e) => setRoot(e.target.value)}>
                      {roots.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </Select>
                  </Field>
                  <Field label="Path inside the root" htmlFor="scan-path" hint="Relative path. It cannot leave the root.">
                    <Input id="scan-path" value={path} onChange={(e) => setPath(e.target.value)} placeholder="my-project" className="font-mono" />
                  </Field>
                </div>
              )}
              {method === "directory" && roots.length === 0 && (
                <Notice title="Server-side directory scans are disabled on this server">
                  Scan a project from a terminal instead with <code className="text-xs">mcpaudit scan /path/to/project</code>; results appear under
                  Assessments when the CLI and the server share a data directory. Operators can enable this with{" "}
                  <code className="text-xs">MCPAUDIT_SCAN_ROOTS</code>.
                </Notice>
              )}
              {method === "live" && (
                <Notice title="Live assessments are not available in this version">
                  MCPAudit currently performs static analysis only. It never connects to the servers it assesses.
                </Notice>
              )}
              {method === "files" && roots.length === 0 && (
                <p className="mt-3 text-xs text-muted">Server-side directory scans are disabled on this server (no scan roots configured).</p>
              )}
            </div>
          </Section>

          <Section title="2 · Options">
            <div className="grid gap-x-6 gap-y-5 md:grid-cols-2">
              <Field label="Project ID" htmlFor="project" hint="Assessments of the same project are compared for tool-definition changes (MCP-TOOL-010).">
                <Input id="project" value={project} onChange={(e) => setProject(e.target.value)} maxLength={200} placeholder={method === "files" ? "upload" : "directory name"} />
              </Field>
              <Field label="Client format" htmlFor="client-format" hint="Override only when detection is ambiguous, e.g. Cline URLs without a type are SSE.">
                <Select id="client-format" value={clientFormat} onChange={(e) => setClientFormat(e.target.value)}>
                  <option value="auto">Detect automatically</option>
                  {CLIENT_FORMATS.map((f) => (
                    <option key={f} value={f}>
                      {f}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Gate threshold" htmlFor="fail-on" hint="Lowest severity that fails the gate. Low-confidence indicators never fail it.">
                <Select id="fail-on" value={failOn} onChange={(e) => setFailOn(e.target.value)}>
                  {FAIL_ON.map((f) => (
                    <option key={f} value={f}>
                      {f}
                    </option>
                  ))}
                </Select>
              </Field>
              <fieldset className="min-w-0">
                <legend className="mb-1 text-xs font-medium text-fg-2">Rule categories</legend>
                <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                  {CATEGORIES.map((c) => (
                    <Checkbox
                      key={c.code}
                      checked={categories.includes(c.code)}
                      onChange={() => toggleCategory(c.code)}
                      label={
                        <>
                          <Mono className="text-muted">{c.code}</Mono> {c.label}
                        </>
                      }
                    />
                  ))}
                </div>
                <p className="mt-1 text-xs text-muted">{categories.length === 0 ? "None selected: all categories run." : `${categories.length} selected; other rules are not run.`}</p>
              </fieldset>
            </div>
          </Section>

          <div className="flex flex-wrap items-center gap-3 border-t border-line pt-5">
            <Button type="submit" variant="primary" disabled={!canSubmit} busy={busy}>
              {busy ? "Assessing…" : method === "directory" ? "Assess directory" : "Assess files"}
            </Button>
            <span className="text-xs text-muted">
              {method === "files" && files.length === 0 && "Add at least one file to start."}
              {method === "files" && files.length > 0 && `${files.length} file${files.length === 1 ? "" : "s"} ready.`}
              {method === "live" && "Choose another input."}
            </span>
          </div>
        </div>

        <aside className="min-w-0 space-y-8" aria-label="About this assessment">
          <Section title="What happens">
            <ol className="space-y-2.5 text-sm text-fg-2">
              {[
                "Files are parsed as data. Nothing they reference is executed, installed or contacted.",
                "Every applicable rule runs. Checks that cannot run are reported as skipped or not performed, never as passed.",
                "Secrets are masked before anything is stored. Uploads are not written to disk.",
                "The redacted result is saved and opened. The gate result applies the threshold above.",
              ].map((t, i) => (
                <li key={i} className="flex gap-2.5">
                  <span className="mt-px font-mono text-xs text-faint">{i + 1}</span>
                  <span>{t}</span>
                </li>
              ))}
            </ol>
          </Section>

          <Section title="Supported client formats" description="Verified against the client's current documentation, or not">
            <Panel>
              <table className="table">
                <tbody>
                  {FORMATS.map((f) => (
                    <tr key={f.client}>
                      <td>
                        <div className="text-fg">{f.client}</div>
                        <div className="font-mono text-xs break-normal text-muted">{f.files}</div>
                      </td>
                      <td className="text-right whitespace-nowrap">
                        <span className={cx("text-2xs font-medium", f.verified ? "text-ok" : "text-muted")}>{f.verified ? "verified" : "unverified"}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Panel>
            <dl className="mt-3 space-y-1.5 text-xs">
              {OTHER_INPUTS.map(([k, v]) => (
                <div key={k}>
                  <dt className="font-medium text-fg-2">{k}</dt>
                  <dd className="text-muted">{v}</dd>
                </div>
              ))}
            </dl>
          </Section>

          <Section title="Limitations">
            <ul className="space-y-1.5 text-sm text-fg-2">
              <li>Server code, runtime behaviour and tool output are not examined. A clean result is not proof of safety.</li>
              <li>Prompt-injection results are heuristic indicators that need manual review.</li>
              <li>
                Known-vulnerability checks need the vulnerability database:{" "}
                <span className={cx("font-medium", db === "fresh" ? "text-ok" : "text-warn")}>
                  {db === "fresh" ? "installed" : db === "stale" ? "installed but stale" : db === "missing" ? "not installed, so they will be skipped" : "status unknown"}
                </span>
                .
              </li>
              {limits && <li>{limits.max_concurrent_scans} assessments can run at once on this server.</li>}
            </ul>
          </Section>
        </aside>
      </form>
    </>
  );
}
