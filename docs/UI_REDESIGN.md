# Dashboard redesign (v0.2 UI)

## Assessment of the previous UI

* **Generic composition.** Every page was the same stack of rounded,
  bordered cards. The overview opened with four KPI tiles, two of which
  ("Scans stored", "Results across all scans") carried no operational
  meaning.
* **Charts without analysis.** A Recharts bar chart repeated the five
  severity counts shown elsewhere. The risk trend line mixed every project
  into one series, so its slope meant nothing.
* **No cross-assessment view of findings.** Findings could only be reached one
  scan at a time. There was no answer to "what is open right now, across
  projects".
* **Weak scan-detail hierarchy.** Metadata was squeezed into one subtitle line,
  and the parts of the assessment (checks performed, skipped, not performed,
  input issues, limitations) were scattered across six cards in arbitrary
  order. It was hard to see what had and had not been inspected.
* **Inconsistent severity language.** Badges, chart colours and table cells
  each used different colours (Tailwind orange/yellow/red presets).
* **Thin application shell.** There was no assessment context, no server or
  vulnerability-database status, a mobile nav that scrolled sideways, and
  `window.confirm` for destructive actions.
* **Rule library** was a plain table. The detail page put each paragraph in
  its own card.

## Design language

* **Surfaces, not cards.** The page background (`#F7F8FA`) holds white
  *panels* only where grouping is needed (tables, evidence). Most structure
  comes from section headings, hairline rules and alignment.
* **Type scale.** 12 / 13 / 14 / 16 / 20 px, Inter (self-hosted, variable),
  weights 400 / 500 / 600 only. Technical values (IDs, hashes, paths, rule
  IDs, timestamps, commands, evidence) are set in the system monospace stack.
  Numbers are tabular.
* **Colour.** Neutral greys, one accent (`#244B8F`) for links, focus and
  primary actions, and the five severity colours, used identically
  everywhere: a severity is always a small square marker plus a label, and
  critical alone is a solid fill. Status colours (amber for skipped or stale,
  red for errors) are separate from severity.
* **Density.** 32 px table rows, 13 px body text in tables, compact toolbars
  and no decorative whitespace. Pages are capped at 1280 px.
* **Icons.** Lucide, 16 px, stroke 1.75, only in navigation, buttons and
  status lines.
* **Tokens.** CSS variables in `index.css` mapped into Tailwind's theme. A
  restrained dark theme reuses the same tokens.

## Information architecture

| Route | Page |
|---|---|
| `/` | Overview: operational status |
| `/new` | New assessment |
| `/assessments` | Assessments: every stored scan, filter, select, compare, delete |
| `/assessments/:id` | Assessment detail |
| `/assessments/:id/findings/:fid` | Finding detail |
| `/findings` | Findings across assessments (latest per project, or all) |
| `/compare` | History & comparison |
| `/rules`, `/rules/:id` | Rules library (list and detail side by side on wide screens) |
| `/reports` | Report exports per assessment |
| `/settings` | Settings |

The old paths (`/scan`, `/scans/…`, `/history`) redirect.

## Backend support

One read-only endpoint is added, `GET /api/v1/findings`. It serves the
existing findings index joined with its scan, with filters for scope (latest
scan per project, or all), severity, kind, confidence, category, rule,
project, scan and suppression, plus sorting and pagination. Nothing else in
the API changes.

## Real data only

Every figure comes from the API: overview, scans, findings index, settings
(vulnerability database) and comparison. Where the API has no data, the UI
says so. Live assessments are shown as unavailable in this version, not
simulated.
