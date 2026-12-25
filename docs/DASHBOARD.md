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

## Design

The interface follows the design language in [UI_REDESIGN.md](UI_REDESIGN.md):
a restrained neutral palette, one accent colour, five severity colours used
identically everywhere, Inter for text and monospace for technical values
(IDs, paths, rule IDs, timestamps, evidence). Structure comes from section
headings and hairlines rather than cards. Tokens are CSS variables in
`frontend/src/index.css`, and every page is built from the components in
`frontend/src/components/ui.tsx`. Light and dark themes follow the operating
system.

## Pages

| Route | Page | Content |
|---|---|---|
| `/` | Overview | Open results by severity (latest assessment per project), the highest-severity open results, projects, recent assessments; vulnerability-database status and freshness, coverage gaps (assessments with skipped or unperformed checks), tool-definition changes (MCP-TOOL-010), assessment activity over 14 days |
| `/new` | New assessment | Input choice: configuration files, server directory (only when the operator configured scan roots) or live server (shown as not available). Drag-and-drop upload with per-file size and type checks, options (project ID, client format, gate threshold, rule categories), what happens, supported client formats with their verification status, limitations |
| `/assessments` | Assessments | Every stored assessment with project filter and pagination; select two to compare, or several to delete (confirmation dialog) |
| `/assessments/:id` | Assessment detail | Metadata, overall result, result, check and input counts, vulnerability-data status at the time, severity distribution; incomplete-assessment and unsupported-file notices; filterable results; coverage (skipped or not performed with reasons, then every check performed); inputs (servers recognised, input issues, unrecognised files); limitations; export (HTML, Markdown, JSON, SARIF); delete |
| `/assessments/:id/findings/:fid` | Finding detail | Severity, type, confidence, rule; evidence (masked, with copy buttons), explanation, impact, severity rationale, remediation; the rule's detection logic and limitations; references; optional AI explanation |
| `/findings` | Findings | Results across assessments (latest per project, or all) with filters for severity, category, type, confidence, project, status (open or suppressed) and rule ID, and sorting; filters are kept in the URL |
| `/compare` | History & comparison | Pick a project and two of its assessments. Changes in the input (files, servers added or removed, tools, manifests, scanner and rule-set versions, vulnerability data, changed tool definitions) are shown separately from changes in the results (new, resolved, persistent) |
| `/reports` | Reports | Download any stored assessment as HTML, Markdown, JSON or SARIF |
| `/rules` | Rules library | Catalogue grouped by category with search and filters; rule detail beside it: rationale, detection logic, limitations and false positives, impact, remediation, severity modifiers, references |
| `/settings` | Settings | Retention and purge (with confirmation); vulnerability database; operator-set limits and scan roots; optional AI explanations |

Paths from the first dashboard version (`/scan`, `/scans/…`, `/history`) redirect.

## Security

* Same origin as the API, so no CORS. Every state-changing request sends the
  `X-MCPAudit-Request` header the API requires.
* Dashboard pages are served with `default-src 'none'; script-src 'self';
  style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:;
  frame-ancestors 'none'`. The build has no inline scripts or styles; the Inter
  font is bundled (no third-party font requests).
* All scanned text is rendered as React text nodes; there is no
  `dangerouslySetInnerHTML`. References are links only when they are
  http(s), and open with `rel="noopener noreferrer"`.
* Destructive actions (delete, purge) use an accessible confirmation dialog
  (focus trapped, Escape cancels).
* If the server requires a token, the dashboard asks for it after the first
  401 and keeps it in `sessionStorage` (cleared when the tab closes, never in
  `localStorage`). Report downloads go through `fetch` so the token is sent.
* Hash routing: the server only ever serves `index.html` at `/` plus hashed
  assets. Static files are confined to the build directory (no symlink
  following).
