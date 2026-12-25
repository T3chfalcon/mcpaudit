# MCPAudit dashboard

A web interface served by `mcpaudit serve` from the same origin as the API
(`http://127.0.0.1:8765/`). It shows only what the API returns: there is no
sample or invented data, and every page has an empty state.

## Build

The dashboard is built into the Python package (`src/mcpaudit/api/webui/`,
git-ignored) and included in wheels when present.

```bash
cd frontend
npm ci --ignore-scripts
npm run build        # type-check + production build
npm test             # Vitest + Testing Library
```

Without a build, `/` shows a short "dashboard has not been built" page and the
API still works.

Development with hot reload: run `mcpaudit serve`, then `npm run dev` in
`frontend/`. Vite proxies `/api` to `127.0.0.1:8765`.

## Pages

| Page | Content |
|---|---|
| Overview | Stored scans, projects, open results in each project's latest scan, results across all scans, severity chart, risk-score trend, latest scan per project, recent scans |
| New scan | Upload configuration files (with project ID, categories, client format, gate threshold); server-side directory scan when the operator configured scan roots, otherwise the equivalent CLI command; a panel explaining what the scan does and does not do |
| Scan results | Risk rating, findings / indicators / observations, check statuses (passed, with findings, skipped, could not be performed, not applicable) and the reasons for skipped checks, vulnerability-data status, filterable results, recognised servers, input problems, unrecognised files, limitations, export (HTML, Markdown, JSON), delete |
| Finding details | Explanation, affected component, location and JSON pointer, evidence (masked), severity rationale, impact, remediation, the rule's detection logic and limitations, references; optional "Explain with AI" panel when enabled, labelled advisory |
| Scan history | Paginated list with project filter; select two scans to compare (new / resolved / unchanged); export; delete |
| Rule library | All rules with category filter and search; rule page with detection logic, limitations, severity modifiers, references |
| Settings | Retention (days or keep forever) and purge; vulnerability-database status; operator-set scanner limits and scan roots; optional AI explanations (off by default; evidence opt-in; model and effort; SDK and credential status) |

## Security

* Same origin as the API, so no CORS. Every state-changing request sends the
  `X-MCPAudit-Request` header the API requires.
* Dashboard pages are served with `default-src 'none'; script-src 'self';
  style-src 'self'; connect-src 'self'; img-src 'self' data:;
  frame-ancestors 'none'`. The build has no inline scripts or styles.
* All scanned text is rendered as React text nodes; there is no
  `dangerouslySetInnerHTML`. References are links only when they are
  http(s), and open with `rel="noopener noreferrer"`.
* If the server requires a token, the dashboard asks for it after the first
  401 and keeps it in `sessionStorage` (cleared when the tab closes, never in
  `localStorage`). Report downloads go through `fetch` so the token is sent.
* Hash routing: the server only ever serves `index.html` at `/` plus hashed
  assets. Static files are confined to the build directory (no symlink
  following).
