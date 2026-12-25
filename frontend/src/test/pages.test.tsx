import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../App";
import { XSS, emptyOverview, finding, indexEntry, indexPage, mockApi, rule, scanResult, settingsView, summary } from "./fixtures";

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppRoutes />
    </MemoryRouter>,
  );
}

const populated = {
  ...emptyOverview,
  total_scans: 3,
  total_projects: 2,
  findings_all_scans: 7,
  open_findings_latest: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
  latest_per_project: [summary()],
  recent: [summary({ checks_skipped: 2, checks_error: 1 })],
  trend: [],
};

const calls = (fn: ReturnType<typeof mockApi>, part: string) => fn.mock.calls.map(([u]) => String(u)).filter((u) => u.includes(part));

describe("Shell", () => {
  it("shows grouped navigation and server status", async () => {
    mockApi({ "GET /stats/overview": emptyOverview, "GET /settings": settingsView });
    renderAt("/");
    const nav = screen.getByRole("navigation", { name: "Main" });
    for (const label of ["Overview", "New assessment", "Assessments", "Findings", "History & comparison", "Reports", "Rules library", "Settings"]) {
      expect(within(nav).getByRole("link", { name: label })).toBeInTheDocument();
    }
    const status = screen.getByRole("group", { name: "Server status" });
    expect(await within(status).findByText("MCPAudit 0.1.0.dev0")).toBeInTheDocument();
    expect(within(status).getByText("Not installed")).toBeInTheDocument();
  });

  it("redirects paths from the first dashboard version", async () => {
    mockApi({ "GET /scans/scan-1": scanResult(), "GET /settings": settingsView });
    renderAt("/scans/scan-1");
    expect(await screen.findByRole("heading", { level: 1, name: "demo" })).toBeInTheDocument();
  });

  it("has a not-found page", () => {
    mockApi({});
    renderAt("/nowhere");
    expect(screen.getByText("Page not found")).toBeInTheDocument();
  });
});

describe("Overview", () => {
  it("shows an honest empty state with no assessments", async () => {
    mockApi({ "GET /stats/overview": emptyOverview, "GET /settings": settingsView });
    renderAt("/");
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
    expect(screen.getByText("Vulnerability database not installed")).toBeInTheDocument();
    expect(screen.queryByText("Open results")).not.toBeInTheDocument();
  });

  it("shows open results, coverage gaps, tool changes and top findings from the API", async () => {
    const fn = mockApi({
      "GET /stats/overview": populated,
      "GET /settings": { ...settingsView, vulndb: { available: true, source: "OSV export", snapshot_at: "2026-11-01T00:00:00Z", stale: true } },
      "GET /findings": (url: string) =>
        url.includes("MCP-TOOL-010")
          ? indexPage([indexEntry({ rule_id: "MCP-TOOL-010", finding_id: "MCPA-T", affected_name: "files/read_file", title: "Tool definition changed" })])
          : indexPage([indexEntry({ severity: "critical", title: "Container runs privileged" })], { total: 3 }),
    });
    renderAt("/");
    expect(await screen.findByRole("img", { name: /Open results by severity: 1 critical, 2 high/ })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "Container runs privileged" })).toHaveAttribute("href", "/assessments/scan-1/findings/MCPA-0000000000000001");
    expect(screen.getByText("1 of 3 open results")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "files/read_file" })).toBeInTheDocument();
    expect(screen.getAllByText("1 not performed").length).toBe(2); // coverage gaps + recent table
    expect(screen.getAllByText("2 skipped").length).toBeGreaterThan(0);
    expect(await screen.findByText("Vulnerability database is stale")).toBeInTheDocument();
    expect(calls(fn, "/findings").some((u) => u.includes("scope=latest"))).toBe(true);
  });
});

describe("Assessment detail", () => {
  it("shows what was inspected and what was not", async () => {
    mockApi({ "GET /scans/scan-1": scanResult(), "GET /settings": settingsView });
    renderAt("/assessments/scan-1");
    expect(await screen.findByRole("heading", { level: 1, name: "demo" })).toBeInTheDocument();
    expect(screen.getByText("Incomplete assessment")).toBeInTheDocument();
    expect(screen.getByText(/Skipped and unperformed checks are never counted as passed/)).toBeInTheDocument();
    expect(screen.getByText("vulnerability database not installed")).toBeInTheDocument();
    expect(screen.getByText("parse.invalid_json")).toBeInTheDocument();
    expect(screen.getByText("tsconfig.json")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Results (2 of 2)" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Limitations" })).toBeInTheDocument();
    expect(screen.getAllByText("indicator").length).toBeGreaterThan(0);
  });

  it("filters results", async () => {
    mockApi({ "GET /scans/scan-1": scanResult(), "GET /settings": settingsView });
    renderAt("/assessments/scan-1");
    await screen.findByRole("heading", { name: "Results (2 of 2)" });
    await userEvent.click(screen.getByRole("radio", { name: /Indicators/ }));
    expect(screen.getByRole("heading", { name: "Results (1 of 2)" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("radio", { name: "All" }));
    await userEvent.type(screen.getByLabelText("Search results"), "privilege");
    expect(screen.getByRole("heading", { name: "Results (1 of 2)" })).toBeInTheDocument();
  });

  it("renders scanned text as text, never as HTML", async () => {
    const evil = scanResult({
      project_id: XSS,
      findings: [finding({ title: XSS, evidence: { summary: XSS, snippet: XSS, matched: XSS, context: { k: XSS } }, affected: { type: "server", name: XSS } })],
    });
    mockApi({ "GET /scans/scan-1": evil, "GET /settings": settingsView });
    const { container } = renderAt("/assessments/scan-1");
    await screen.findByRole("heading", { name: "Results (1 of 1)" });
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getAllByText(XSS).length).toBeGreaterThan(1);
  });

  it("deletes only after confirming in the dialog", async () => {
    const fn = mockApi({
      "GET /scans/scan-1": scanResult(),
      "DELETE /scans/scan-1": new Response(null, { status: 204 }),
      "GET /scans": { total: 0, limit: 25, offset: 0, scans: [] },
      "GET /settings": settingsView,
      "GET /stats/overview": emptyOverview,
    });
    renderAt("/assessments/scan-1");
    await userEvent.click(await screen.findByRole("button", { name: "Delete" }));
    const dialog = screen.getByRole("alertdialog", { name: "Delete this assessment?" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(fn.mock.calls.some(([, init]) => (init as RequestInit)?.method === "DELETE")).toBe(false);
    await userEvent.click(screen.getByRole("button", { name: "Delete" }));
    await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Delete assessment" }));
    await waitFor(() => expect(fn.mock.calls.some(([, init]) => (init as RequestInit)?.method === "DELETE")).toBe(true));
    expect(await screen.findByRole("heading", { level: 1, name: "Assessments" })).toBeInTheDocument();
  });

  it("closes the dialog with Escape", async () => {
    mockApi({ "GET /scans/scan-1": scanResult(), "GET /settings": settingsView });
    renderAt("/assessments/scan-1");
    await userEvent.click(await screen.findByRole("button", { name: "Delete" }));
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();
    expect(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Cancel" })).toHaveFocus();
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("states a clean result honestly", async () => {
    const clean = scanResult({
      findings: [],
      checks: [{ rule_id: "MCP-CFG-003", target: "server:s", status: "passed", reason: null }],
      summary: { ...scanResult().summary, counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, counts_by_kind: { finding: 0, indicator: 0, observation: 0 }, risk_rating: "none", risk_score: 0 },
    });
    mockApi({ "GET /scans/scan-1": clean, "GET /settings": settingsView });
    renderAt("/assessments/scan-1");
    expect(await screen.findByText(/Every applicable check ran and none produced a result/)).toBeInTheDocument();
    expect(screen.queryByText("Incomplete assessment")).toBeNull();
  });

  it("shows a not-found error", async () => {
    mockApi({ "GET /settings": settingsView });
    renderAt("/assessments/missing");
    expect(await screen.findByRole("alert")).toHaveTextContent("not found");
  });
});

describe("Finding detail", () => {
  it("explains indicators, shows evidence and only links http(s) references", async () => {
    mockApi({
      "GET /scans/scan-1/findings": {
        finding: finding({ kind: "indicator", references: ["https://owasp.org/x", "javascript:alert(1)"] }),
        rule: rule(),
      },
      "GET /settings": settingsView,
    });
    renderAt("/assessments/scan-1/findings/MCPA-0000000000000001");
    expect(await screen.findByText(/requires manual validation/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "https://owasp.org/x" })).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).toBeNull();
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
    expect(screen.getByText("argv0 is sudo")).toBeInTheDocument();
    expect(screen.getByText("Escalation inside the binary is not visible.")).toBeInTheDocument();
    expect(screen.getByText("Run MCP servers as an unprivileged user.")).toBeInTheDocument();
    expect(screen.getByText("sudo node s.js")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy location" })).toBeInTheDocument();
  });

  it("copies technical evidence", async () => {
    mockApi({ "GET /scans/scan-1/findings": { finding: finding(), rule: rule() }, "GET /settings": settingsView });
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    renderAt("/assessments/scan-1/findings/MCPA-0000000000000001");
    await userEvent.click(await screen.findByRole("button", { name: "Copy finding ID" }));
    expect(writeText).toHaveBeenCalledWith("MCPA-0000000000000001");
    expect(await screen.findByRole("button", { name: "Copy finding ID: copied" })).toBeInTheDocument();
  });
});

describe("Findings", () => {
  it("lists findings across assessments and puts filters in the request", async () => {
    const fn = mockApi({
      "GET /findings": indexPage([indexEntry(), indexEntry({ finding_id: "MCPA-2", rule_id: "MCP-INJ-001", kind: "indicator", severity: "medium", title: "Instruction override" })]),
      "GET /stats/overview": populated,
      "GET /settings": settingsView,
    });
    renderAt("/findings");
    expect(await screen.findByRole("link", { name: "Instruction override" })).toHaveAttribute("href", "/assessments/scan-1/findings/MCPA-2");
    await userEvent.click(screen.getByRole("button", { name: "Critical" }));
    await userEvent.selectOptions(screen.getByLabelText("Category filter"), "CFG");
    await userEvent.click(screen.getByRole("radio", { name: "All assessments" }));
    await waitFor(() => {
      const last = calls(fn, "/findings").at(-1) ?? "";
      expect(last).toContain("severity=critical");
      expect(last).toContain("category=CFG");
      expect(last).toContain("scope=all");
    });
    expect(screen.getByRole("button", { name: "Critical" })).toHaveAttribute("aria-pressed", "true");
  });

  it("has distinct empty states", async () => {
    mockApi({ "GET /findings": indexPage([]), "GET /stats/overview": populated, "GET /settings": settingsView });
    renderAt("/findings?severity=critical");
    expect(await screen.findByText("No results match these filters")).toBeInTheDocument();
  });
});

describe("New assessment", () => {
  it("uploads files with options and opens the result", async () => {
    const fn = mockApi({
      "GET /settings": settingsView,
      "POST /scans": { scan: summary({ scan_id: "new-1" }), gate: { fail_on: "high", passed: true, failing_results: 0 }, unsupported_files: [] },
      "GET /scans/new-1": scanResult({ scan_id: "new-1" }),
    });
    renderAt("/new");
    const submit = await screen.findByRole("button", { name: "Assess files" });
    expect(submit).toBeDisabled();
    await userEvent.upload(screen.getByLabelText("Configuration files"), new File(['{"mcpServers": {}}'], ".mcp.json", { type: "application/json" }));
    expect(screen.getByText("1 file ready.")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Project ID"), "team-a");
    await userEvent.click(screen.getByLabelText(/SEC/));
    await userEvent.click(submit);
    await screen.findByRole("heading", { level: 1, name: "demo" });
    const post = fn.mock.calls.find(([, init]) => (init as RequestInit)?.method === "POST");
    const body = (post?.[1] as RequestInit).body as FormData;
    expect(body.getAll("files")).toHaveLength(1);
    expect(body.get("project_id")).toBe("team-a");
    expect(body.getAll("categories")).toEqual(["SEC"]);
    expect(body.get("fail_on")).toBe("high");
  });

  it("explains what happens, supported formats and what is not available", async () => {
    mockApi({ "GET /settings": settingsView });
    renderAt("/new");
    expect(await screen.findByText(/Nothing they reference is executed, installed or contacted/)).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: /Live server/ })).toBeDisabled();
    expect(screen.getByRole("radio", { name: /Server directory/ })).toBeDisabled();
    expect(screen.getAllByText("unverified").length).toBeGreaterThan(0);
    expect(await screen.findByText("not installed, so they will be skipped")).toBeInTheDocument();
  });

  it("warns about unsupported files and size limits", async () => {
    mockApi({ "GET /settings": { ...settingsView, limits: { ...settingsView.limits, max_file_bytes: 10 } } });
    renderAt("/new");
    await screen.findByText(/up to 20 files/);
    await userEvent.upload(screen.getByLabelText("Configuration files"), [new File(["x".repeat(20)], "big.json"), new File(["x"], "notes.md")], { applyAccept: false });
    expect(screen.getByText("exceeds size limit")).toBeInTheDocument();
    expect(screen.getByText(/unsupported type: will be reported/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Assess files" })).toBeDisabled();
  });

  it("offers directory assessments only when the server allows them", async () => {
    mockApi({ "GET /settings": { ...settingsView, scan_roots: ["projects"] } });
    renderAt("/new");
    await userEvent.click(await screen.findByRole("radio", { name: /Server directory/ }));
    expect(screen.getByRole("button", { name: "Assess directory" })).toBeEnabled();
    expect(screen.getByLabelText("Path inside the root")).toBeInTheDocument();
  });
});

describe("Assessments and comparison", () => {
  it("compares two selected assessments, older as base", async () => {
    const newer = summary({ scan_id: "s-new", finished_at: "2026-12-02T00:00:00Z" });
    const older = summary({ scan_id: "s-old", finished_at: "2026-12-01T00:00:00Z" });
    const fn = mockApi({
      "GET /scans/s-new": scanResult({ scan_id: "s-new", compared_with: "s-old" }),
      "GET /scans/s-old": scanResult({ scan_id: "s-old", inventory: { ...scanResult().inventory, servers: [] } }),
      "GET /scans": { total: 2, limit: 25, offset: 0, scans: [newer, older] },
      "GET /stats/overview": populated,
      "GET /settings": settingsView,
      "GET /compare": { base: "s-old", head: "s-new", new: [{ finding_id: "MCPA-1", rule_id: "MCP-CFG-001", title: "Shell", severity: "high", kind: "finding", confidence: "high", affected: "server: a", location: ".mcp.json:3" }], resolved: [], unchanged: [] },
    });
    renderAt("/assessments");
    await userEvent.click(await screen.findByLabelText("Select scan s-new"));
    await userEvent.click(screen.getByLabelText("Select scan s-old"));
    await userEvent.click(screen.getByRole("button", { name: "Compare selected" }));
    expect(await screen.findByRole("heading", { name: "Changes in the results" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Changes in the input" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Shell" })).toHaveAttribute("href", "/assessments/s-new/findings/MCPA-1");
    expect(screen.getByText("+ added")).toBeInTheDocument();
    const url = calls(fn, "/compare")[0] ?? "";
    expect(url).toContain("base=s-old");
    expect(url).toContain("head=s-new");
  });

  it("has an empty state", async () => {
    mockApi({ "GET /scans": { total: 0, limit: 25, offset: 0, scans: [] }, "GET /stats/overview": emptyOverview, "GET /settings": settingsView });
    renderAt("/assessments");
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
  });

  it("guides the user when nothing is chosen to compare", async () => {
    mockApi({ "GET /stats/overview": populated, "GET /settings": settingsView });
    renderAt("/compare");
    expect(await screen.findByText("Choose what to compare")).toBeInTheDocument();
  });
});

describe("Reports", () => {
  it("downloads a report through fetch with feedback", async () => {
    const fn = mockApi({
      "GET /scans": { total: 1, limit: 25, offset: 0, scans: [summary()] },
      "GET /scans/scan-1/report": new Response("{}", { status: 200 }),
      "GET /settings": settingsView,
    });
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: vi.fn(() => "blob:x"), revokeObjectURL: vi.fn() }));
    renderAt("/reports");
    await userEvent.click(await screen.findByRole("button", { name: "Download SARIF 2.1.0 report for scan-1" }));
    expect(await screen.findByText("SARIF 2.1.0 report for demo downloaded.")).toBeInTheDocument();
    expect(calls(fn, "/report").some((u) => u.includes("format=sarif"))).toBe(true);
  });
});

describe("Rules", () => {
  it("lists and filters rules", async () => {
    mockApi({ "GET /rules": [rule(), rule({ id: "MCP-SEC-001", category: "SEC", title: "Private key" })], "GET /settings": settingsView });
    renderAt("/rules");
    expect(await screen.findByText("MCP-SEC-001")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Category filter"), "SEC");
    expect(screen.queryByText("MCP-CFG-003")).toBeNull();
  });

  it("shows a rule's logic, limitations and safe references", async () => {
    mockApi({ "GET /rules/MCP-CFG-003": rule(), "GET /rules": [rule()], "GET /settings": settingsView });
    renderAt("/rules/MCP-CFG-003");
    expect(await screen.findByText("Escalation inside the binary is not visible.")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Limitations and false positives" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).toBeNull();
  });
});

describe("Settings", () => {
  it("saves retention", async () => {
    const fn = mockApi({ "GET /settings": settingsView, "PUT /settings": { ...settingsView, settings: { ...settingsView.settings, retention_days: 30 } } });
    renderAt("/settings");
    expect(await screen.findByText(/Known-vulnerability checks \(MCP-DEP-001\) are reported as skipped/)).toBeInTheDocument();
    const days = screen.getByLabelText(/Delete assessments older than/);
    await userEvent.clear(days);
    await userEvent.type(days, "30");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Saved.");
    const put = fn.mock.calls.find(([, init]) => (init as RequestInit)?.method === "PUT");
    expect(JSON.parse(String((put?.[1] as RequestInit).body))).toEqual({ retention_days: 30 });
  });

  it("rejects an invalid retention period before sending", async () => {
    mockApi({ "GET /settings": settingsView });
    renderAt("/settings");
    const days = await screen.findByLabelText(/Delete assessments older than/);
    await userEvent.clear(days);
    await userEvent.type(days, "0");
    expect(screen.getByText(/whole number of days between 1 and 3650/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("confirms before purging", async () => {
    const fn = mockApi({ "GET /settings": settingsView, "POST /maintenance/purge": { removed: 2 } });
    renderAt("/settings");
    await userEvent.click(await screen.findByRole("button", { name: "Purge now" }));
    await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Purge now" }));
    expect(await screen.findByText("Removed 2 assessments older than 90 days.")).toBeInTheDocument();
    expect(calls(fn, "/maintenance/purge")).toHaveLength(1);
  });

  it("keeps AI off by default and saves AI settings explicitly", async () => {
    const fn = mockApi({ "GET /settings": settingsView, "PUT /settings": settingsView });
    renderAt("/settings");
    const enable = await screen.findByLabelText("Enable AI explanations");
    expect(enable).not.toBeChecked();
    expect(screen.getByLabelText(/Include redacted evidence/)).not.toBeChecked();
    expect(screen.getByText(/never creates findings or changes severities/)).toBeInTheDocument();
    await userEvent.click(enable);
    await userEvent.click(screen.getByRole("button", { name: "Save AI settings" }));
    await screen.findAllByText("Saved.");
    const put = fn.mock.calls.find(([, init]) => (init as RequestInit)?.method === "PUT");
    expect(JSON.parse(String((put?.[1] as RequestInit).body))).toEqual({
      ai_enabled: true,
      ai_include_evidence: false,
      ai_model: "claude-opus-5-5",
      ai_effort: "medium",
    });
  });
});

describe("AI panel", () => {
  const explanation = {
    kind: "finding",
    finding_id: "MCPA-0000000000000001",
    requested_model: "claude-opus-5-5",
    model: "claude-opus-5-5",
    include_evidence: false,
    served_by_fallback: false,
    created_at: "2026-12-01T12:00:00Z",
    text: `Run as non-root. ${XSS}`,
  };

  it("is hidden when AI is disabled and nothing was generated", async () => {
    mockApi({ "GET /scans/scan-1/findings": { finding: finding(), rule: rule() }, "GET /settings": settingsView, "GET /scans/scan-1/explanations": [] });
    renderAt("/assessments/scan-1/findings/MCPA-0000000000000001");
    await screen.findByText("Run MCP servers as an unprivileged user.");
    expect(screen.queryByRole("button", { name: "Explain with AI" })).toBeNull();
  });

  it("states what is sent, requests an explanation and labels it advisory", async () => {
    const enabled = { ...settingsView, settings: { ...settingsView.settings, ai_enabled: true } };
    let stored: unknown[] = [];
    const fn = mockApi({
      "GET /scans/scan-1/findings": { finding: finding(), rule: rule() },
      "GET /settings": enabled,
      "GET /scans/scan-1/explanations": () => stored,
      "POST /scans/scan-1/explain": () => {
        stored = [explanation];
        return explanation;
      },
    });
    const { container } = renderAt("/assessments/scan-1/findings/MCPA-0000000000000001");
    expect(await screen.findByText(/nothing from the scanned files/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Explain with AI" }));
    expect(await screen.findByText(/Advisory: may contain mistakes; findings and severities are unchanged/)).toBeInTheDocument();
    expect(screen.getByText(/Run as non-root\./)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    const post = fn.mock.calls.find(([u, init]) => String(u).includes("/explain") && (init as RequestInit)?.method === "POST");
    expect(JSON.parse(String((post?.[1] as RequestInit).body))).toEqual({ finding_id: "MCPA-0000000000000001" });
  });
});

describe("Authentication", () => {
  it("asks for a token after a 401 and keeps it in session storage", async () => {
    mockApi({ "GET /rules": new Response(JSON.stringify({ detail: "authentication required" }), { status: 401 }) });
    const reload = vi.fn();
    vi.stubGlobal("location", { ...window.location, reload });
    renderAt("/rules");
    const box = await screen.findByText(/requires an API token/);
    const form = box.closest("form") as HTMLFormElement;
    await userEvent.type(within(form).getByLabelText("API token"), "tok-123");
    await userEvent.click(within(form).getByRole("button", { name: "Use token" }));
    expect(sessionStorage.getItem("mcpaudit.token")).toBe("tok-123");
    expect(localStorage.getItem("mcpaudit.token")).toBeNull();
  });
});
