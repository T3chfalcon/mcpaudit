import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../App";
import { XSS, emptyOverview, finding, mockApi, rule, scanResult, settingsView, summary } from "./fixtures";

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppRoutes />
    </MemoryRouter>,
  );
}

describe("Overview", () => {
  it("shows an honest empty state with no scans", async () => {
    mockApi({ "GET /stats/overview": emptyOverview });
    renderAt("/");
    expect(await screen.findByText("No scans yet")).toBeInTheDocument();
    expect(screen.queryByText(/Scans stored/)).not.toBeInTheDocument();
  });

  it("shows stored figures and tables", async () => {
    mockApi({
      "GET /stats/overview": {
        ...emptyOverview,
        total_scans: 3,
        total_projects: 2,
        findings_all_scans: 7,
        open_findings_latest: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
        latest_per_project: [summary()],
        recent: [summary()],
        trend: [],
      },
    });
    renderAt("/");
    expect(await screen.findByText("Scans stored")).toBeInTheDocument();
    expect(screen.getByText("7")).toBeInTheDocument();
    expect(screen.getByText("A trend needs at least two scans.")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "demo" })).toHaveLength(2);
  });
});

describe("Scan results", () => {
  it("separates findings, indicators, skipped checks and input problems", async () => {
    mockApi({ "GET /scans/scan-1": scanResult() });
    renderAt("/scans/scan-1");
    expect(await screen.findByRole("heading", { name: "demo" })).toBeInTheDocument();
    expect(screen.getByText(/vulnerability database not installed/)).toBeInTheDocument();
    expect(screen.getByText(/known-vulnerability checks were skipped, not passed/)).toBeInTheDocument();
    expect(screen.getByText("parse.invalid_json")).toBeInTheDocument();
    expect(screen.getByText("tsconfig.json")).toBeInTheDocument();
    expect(screen.getByText("Results (2 of 2)")).toBeInTheDocument();
    expect(screen.getAllByText("indicator").length).toBeGreaterThan(0);
  });

  it("filters results", async () => {
    mockApi({ "GET /scans/scan-1": scanResult() });
    renderAt("/scans/scan-1");
    await screen.findByText("Results (2 of 2)");
    await userEvent.selectOptions(screen.getByLabelText("Kind filter"), "indicator");
    expect(screen.getByText("Results (1 of 2)")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Kind filter"), "all");
    await userEvent.type(screen.getByLabelText("Search results"), "privilege");
    expect(screen.getByText("Results (1 of 2)")).toBeInTheDocument();
  });

  it("renders scanned text as text, never as HTML", async () => {
    const evil = scanResult({
      project_id: XSS,
      findings: [finding({ title: XSS, evidence: { summary: XSS, snippet: XSS, matched: XSS, context: { k: XSS } }, affected: { type: "server", name: XSS } })],
    });
    mockApi({ "GET /scans/scan-1": evil });
    const { container } = renderAt("/scans/scan-1");
    await screen.findByText("Results (1 of 1)");
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getAllByText(XSS).length).toBeGreaterThan(1);
  });

  it("deletes after confirmation", async () => {
    const fn = mockApi({ "GET /scans/scan-1": scanResult(), "DELETE /scans/scan-1": new Response(null, { status: 204 }), "GET /scans": { total: 0, limit: 25, offset: 0, scans: [] } });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    renderAt("/scans/scan-1");
    await userEvent.click(await screen.findByRole("button", { name: "Delete" }));
    await waitFor(() => expect(fn.mock.calls.some(([, init]) => (init as RequestInit)?.method === "DELETE")).toBe(true));
  });
});

describe("Finding detail", () => {
  it("explains indicators and only links http(s) references", async () => {
    mockApi({
      "GET /scans/scan-1/findings": {
        finding: finding({ kind: "indicator", references: ["https://owasp.org/x", "javascript:alert(1)"] }),
        rule: rule(),
      },
    });
    renderAt("/scans/scan-1/findings/MCPA-0000000000000001");
    expect(await screen.findByText(/requires manual validation/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "https://owasp.org/x" })).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).toBeNull();
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
    expect(screen.getByText("argv0 is sudo")).toBeInTheDocument();
    expect(screen.getByText("Run MCP servers as an unprivileged user.")).toBeInTheDocument();
  });
});

describe("New scan", () => {
  it("uploads files with options and opens the result", async () => {
    const fn = mockApi({
      "GET /settings": settingsView,
      "POST /scans": { scan: summary({ scan_id: "new-1" }), gate: { fail_on: "high", passed: true, failing_results: 0 }, unsupported_files: [] },
      "GET /scans/new-1": scanResult({ scan_id: "new-1" }),
    });
    renderAt("/scan");
    const submit = await screen.findByRole("button", { name: "Scan files" });
    expect(submit).toBeDisabled();
    expect(screen.getByText(/Server-side directory scans are disabled/)).toBeInTheDocument();
    const input = screen.getByLabelText("Configuration files");
    await userEvent.upload(input, new File(['{"mcpServers": {}}'], ".mcp.json", { type: "application/json" }));
    await userEvent.type(screen.getByLabelText(/Project ID/), "team-a");
    await userEvent.click(screen.getByLabelText(/SEC/));
    await userEvent.click(submit);
    await screen.findByRole("heading", { name: "demo" });
    const post = fn.mock.calls.find(([, init]) => (init as RequestInit)?.method === "POST");
    const body = (post?.[1] as RequestInit).body as FormData;
    expect(body.getAll("files")).toHaveLength(1);
    expect(body.get("project_id")).toBe("team-a");
    expect(body.getAll("categories")).toEqual(["SEC"]);
    expect(body.get("fail_on")).toBe("high");
  });

  it("explains what the scan does not do", async () => {
    mockApi({ "GET /settings": settingsView });
    renderAt("/scan");
    expect(await screen.findByText(/Static only\./)).toBeInTheDocument();
    expect(screen.getByText(/Live connections to MCP servers are not available/)).toBeInTheDocument();
  });

  it("offers directory scans only when the server allows them", async () => {
    mockApi({ "GET /settings": { ...settingsView, scan_roots: ["projects"] } });
    renderAt("/scan");
    expect(await screen.findByRole("button", { name: "Scan directory" })).toBeInTheDocument();
  });
});

describe("History", () => {
  it("compares two selected scans, older as base", async () => {
    const newer = summary({ scan_id: "s-new", finished_at: "2026-12-02T00:00:00Z" });
    const older = summary({ scan_id: "s-old", finished_at: "2026-12-01T00:00:00Z" });
    const fn = mockApi({
      "GET /scans": { total: 2, limit: 25, offset: 0, scans: [newer, older] },
      "GET /compare": { base: "s-old", head: "s-new", new: [{ finding_id: "MCPA-1", rule_id: "MCP-CFG-001", title: "Shell", severity: "high", kind: "finding", confidence: "high", affected: "server: a", location: ".mcp.json:3" }], resolved: [], unchanged: [] },
    });
    renderAt("/history");
    await userEvent.click(await screen.findByLabelText("Select scan s-new"));
    await userEvent.click(screen.getByLabelText("Select scan s-old"));
    await userEvent.click(screen.getByRole("button", { name: "Compare selected" }));
    expect(await screen.findByText("New (1)")).toBeInTheDocument();
    const url = String(fn.mock.calls.find(([u]) => String(u).includes("/compare"))?.[0]);
    expect(url).toContain("base=s-old");
    expect(url).toContain("head=s-new");
  });

  it("has an empty state", async () => {
    mockApi({ "GET /scans": { total: 0, limit: 25, offset: 0, scans: [] } });
    renderAt("/history");
    expect(await screen.findByText("No scans yet")).toBeInTheDocument();
  });
});

describe("Rules", () => {
  it("lists and filters rules", async () => {
    mockApi({ "GET /rules": [rule(), rule({ id: "MCP-SEC-001", category: "SEC", title: "Private key" })] });
    renderAt("/rules");
    expect(await screen.findByText("MCP-SEC-001")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Category filter"), "SEC");
    expect(screen.queryByText("MCP-CFG-003")).toBeNull();
  });

  it("shows a rule's logic and limitations", async () => {
    mockApi({ "GET /rules/MCP-CFG-003": rule() });
    renderAt("/rules/MCP-CFG-003");
    expect(await screen.findByText("Escalation inside the binary is not visible.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).toBeNull();
  });
});

describe("Settings", () => {
  it("saves retention", async () => {
    const fn = mockApi({ "GET /settings": settingsView, "PUT /settings": { ...settingsView, settings: { ...settingsView.settings, retention_days: 30 } } });
    renderAt("/settings");
    expect(await screen.findByText(/Known-vulnerability checks \(MCP-DEP-001\) are reported as skipped/)).toBeInTheDocument();
    const days = screen.getByLabelText(/Delete scans older than/);
    await userEvent.clear(days);
    await userEvent.type(days, "30");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Saved.");
    const put = fn.mock.calls.find(([, init]) => (init as RequestInit)?.method === "PUT");
    expect(JSON.parse(String((put?.[1] as RequestInit).body))).toEqual({ retention_days: 30 });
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
      ai_enabled: true, ai_include_evidence: false, ai_model: "claude-opus-5-5", ai_effort: "medium",
    });
  });
});

describe("AI panel", () => {
  const explanation = {
    kind: "finding", finding_id: "MCPA-0000000000000001", requested_model: "claude-opus-5-5", model: "claude-opus-5-5",
    include_evidence: false, served_by_fallback: false, created_at: "2026-12-01T12:00:00Z", text: `Run as non-root. ${XSS}`,
  };

  it("is hidden when AI is disabled and nothing was generated", async () => {
    mockApi({ "GET /scans/scan-1/findings": { finding: finding(), rule: rule() }, "GET /settings": settingsView, "GET /scans/scan-1/explanations": [] });
    renderAt("/scans/scan-1/findings/MCPA-0000000000000001");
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
      "POST /scans/scan-1/explain": () => { stored = [explanation]; return explanation; },
    });
    const { container } = renderAt("/scans/scan-1/findings/MCPA-0000000000000001");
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
