import { describe, expect, it, vi } from "vitest";

import { ApiError, api, getToken, onUnauthorized, request, setToken } from "../lib/api";
import { safeHref } from "../lib/format";
import { mockApi } from "./fixtures";

function headersOf(fn: ReturnType<typeof mockApi>, call = 0): Headers {
  const init = fn.mock.calls[call]?.[1] as RequestInit;
  return new Headers(init.headers);
}

describe("api client", () => {
  it("adds the CSRF header to state-changing requests only", async () => {
    const fn = mockApi({ "GET /health": { status: "ok" }, "POST /maintenance/purge": { removed: 0 } });
    await api.health();
    await api.purge();
    expect(headersOf(fn, 0).get("X-MCPAudit-Request")).toBeNull();
    expect(headersOf(fn, 1).get("X-MCPAudit-Request")).toBe("1");
    expect((fn.mock.calls[0]?.[1] as RequestInit).credentials).toBe("same-origin");
  });

  it("sends the bearer token from session storage", async () => {
    const fn = mockApi({ "GET /scans": { total: 0, limit: 50, offset: 0, scans: [] } });
    setToken("secret-token-value");
    expect(getToken()).toBe("secret-token-value");
    await api.scans();
    expect(headersOf(fn).get("Authorization")).toBe("Bearer secret-token-value");
    setToken(null);
    expect(getToken()).toBeNull();
    expect(localStorage.length).toBe(0);
  });

  it("notifies on 401 and surfaces server error details", async () => {
    mockApi({ "GET /scans": new Response(JSON.stringify({ detail: "authentication required" }), { status: 401 }) });
    const listener = vi.fn();
    const off = onUnauthorized(listener);
    await expect(api.scans()).rejects.toThrow("authentication required");
    expect(listener).toHaveBeenCalledOnce();
    off();
  });

  it("joins validation error lists", async () => {
    mockApi({ "PUT /settings": new Response(JSON.stringify({ detail: [{ msg: "too big" }, { msg: "bad" }] }), { status: 422 }) });
    const err = await api.updateSettings({ retention_days: 9999 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(422);
    expect((err as ApiError).message).toBe("too big; bad");
  });

  it("encodes path segments", async () => {
    const fn = mockApi({ "GET /scans": {} });
    await request("/scans/" + encodeURIComponent("../x"));
    expect(String(fn.mock.calls[0]?.[0])).toBe("/api/v1/scans/..%2Fx");
  });
});

describe("safeHref", () => {
  it.each([
    ["https://example.com/a", "https://example.com/a"],
    ["http://example.com", "http://example.com/"],
    ["javascript:alert(1)", null],
    ["data:text/html,<script>", null],
    ["vbscript:x", null],
    ["not a url", null],
  ])("%s", (input, expected) => {
    expect(safeHref(input)).toBe(expected);
  });
});
